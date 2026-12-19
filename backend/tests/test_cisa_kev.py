import copy
from datetime import date
from typing import Any

import httpx2
import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from panpanzero.coleta import executar
from panpanzero.fontes.cisa_kev import URL_FEED, CisaKev, interpretar
from panpanzero.modelos import ExecucaoColeta, VulnerabilidadeExplorada
from tests.conftest import cliente_falso, servindo_json


def test_interpreta_catalogo_valido(catalogo_kev: dict[str, Any]) -> None:
    catalogo, registros, rejeitados = interpretar(catalogo_kev)

    assert catalogo.versao == catalogo_kev["catalogVersion"]
    assert rejeitados == 0
    por_cve = {r.cve_id: r for r in registros}
    cisco = por_cve["CVE-2026-20316"]
    assert cisco.fornecedor == "Cisco"
    assert cisco.uso_ransomware_conhecido is True
    assert cisco.triagem_forense is False
    assert cisco.cwes == ["CWE-259"]
    assert cisco.data_inclusao == date(2026, 7, 29)
    assert por_cve["CVE-2026-146888"].uso_ransomware_conhecido is False
    assert por_cve["CVE-2026-146888"].triagem_forense is True
    assert por_cve["CVE-2026-53362"].cwes == []


def test_entrada_invalida_e_descartada_sem_derrubar_o_resto(catalogo_kev: dict[str, Any]) -> None:
    dados = copy.deepcopy(catalogo_kev)
    dados["vulnerabilities"][0]["cveID"] = "CVE-ABC"
    dados["vulnerabilities"][1]["knownRansomwareCampaignUse"] = "Talvez"

    _, registros, rejeitados = interpretar(dados)

    assert rejeitados == 2
    assert [r.cve_id for r in registros] == ["CVE-2026-53362"]


def test_catalogo_sem_campos_obrigatorios_e_recusado(catalogo_kev: dict[str, Any]) -> None:
    dados = copy.deepcopy(catalogo_kev)
    del dados["vulnerabilities"]
    with pytest.raises(ValidationError):
        interpretar(dados)


def _vulns(fabrica: sessionmaker[Session]) -> dict[str, VulnerabilidadeExplorada]:
    with fabrica() as sessao:
        return {v.cve_id: v for v in sessao.scalars(select(VulnerabilidadeExplorada))}


def test_coleta_grava_e_e_idempotente(
    fabrica: sessionmaker[Session], catalogo_kev: dict[str, Any]
) -> None:
    pedidos: list[str] = []

    def responder(req: httpx2.Request) -> httpx2.Response:
        pedidos.append(str(req.url))
        return httpx2.Response(200, json=catalogo_kev)

    with cliente_falso(responder) as cliente:
        primeira = executar(fabrica, CisaKev(), cliente)
        segunda = executar(fabrica, CisaKev(), cliente)

    assert pedidos == [URL_FEED, URL_FEED]
    assert (primeira.status, primeira.itens_lidos, primeira.itens_novos) == ("sucesso", 3, 3)
    assert (segunda.itens_novos, segunda.itens_atualizados) == (0, 0)
    vulns = _vulns(fabrica)
    assert set(vulns) == {"CVE-2026-20316", "CVE-2026-146888", "CVE-2026-53362"}
    assert vulns["CVE-2026-20316"].atualizado_em.tzinfo is not None


def test_coleta_detecta_alteracao(
    fabrica: sessionmaker[Session], catalogo_kev: dict[str, Any]
) -> None:
    with servindo_json(catalogo_kev) as cliente:
        executar(fabrica, CisaKev(), cliente)
    alterado = copy.deepcopy(catalogo_kev)
    alterado["vulnerabilities"][0]["dueDate"] = "2027-01-15"

    with servindo_json(alterado) as cliente:
        execucao = executar(fabrica, CisaKev(), cliente)

    assert (execucao.itens_novos, execucao.itens_atualizados) == (0, 1)
    assert _vulns(fabrica)["CVE-2026-20316"].prazo == date(2027, 1, 15)


def test_entrada_retirada_do_catalogo_fica_marcada(
    fabrica: sessionmaker[Session], catalogo_kev: dict[str, Any]
) -> None:
    with servindo_json(catalogo_kev) as cliente:
        executar(fabrica, CisaKev(), cliente)
    menor = copy.deepcopy(catalogo_kev)
    menor["vulnerabilities"] = menor["vulnerabilities"][1:]
    menor["count"] = 2

    with servindo_json(menor) as cliente:
        executar(fabrica, CisaKev(), cliente)

    vulns = _vulns(fabrica)
    assert len(vulns) == 3  # o histórico é mantido
    assert vulns["CVE-2026-20316"].presente_no_catalogo is False
    assert vulns["CVE-2026-53362"].presente_no_catalogo is True


def test_catalogo_incompleto_nao_marca_retiradas(
    fabrica: sessionmaker[Session], catalogo_kev: dict[str, Any]
) -> None:
    with servindo_json(catalogo_kev) as cliente:
        executar(fabrica, CisaKev(), cliente)
    truncado = copy.deepcopy(catalogo_kev)
    truncado["vulnerabilities"] = truncado["vulnerabilities"][1:]  # "count" continua 3

    with servindo_json(truncado) as cliente:
        executar(fabrica, CisaKev(), cliente)

    assert _vulns(fabrica)["CVE-2026-20316"].presente_no_catalogo is True


def test_falha_http_e_registrada_sem_gravar_dados(fabrica: sessionmaker[Session]) -> None:
    with cliente_falso(lambda _req: httpx2.Response(503)) as cliente:
        execucao = executar(fabrica, CisaKev(), cliente)

    assert execucao.status == "falha"
    assert execucao.erro is not None and "503" in execucao.erro
    assert _vulns(fabrica) == {}
    with fabrica() as sessao:
        assert sessao.scalars(select(ExecucaoColeta.status)).all() == ["falha"]

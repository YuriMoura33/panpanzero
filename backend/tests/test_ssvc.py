import copy
import csv
import io
import json
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from itertools import product
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from panpanzero.coleta import executar
from panpanzero.db import obter_sessao
from panpanzero.fontes.cisa_vulnrichment import (
    CisaVulnrichment,
    extrair_ssvc,
    pendentes,
    url_do_registro,
)
from panpanzero.main import create_app
from panpanzero.modelos import AvaliacaoSsvc, VulnerabilidadeExplorada
from panpanzero.painel import resumo
from panpanzero.ssvc import TABELA_DECISAO, TABELA_MISSAO_BEM_ESTAR, avaliar, decidir
from tests.conftest import cliente_falso

AMOSTRA = Path(__file__).parent / "amostras" / "vulnrichment_cve-2024-3400.json"
HOJE = date(2026, 12, 18)
AGORA = datetime(2026, 12, 18, 12, tzinfo=UTC)


@pytest.fixture
def registro() -> dict[str, Any]:
    """Recorte de um registro real do Vulnrichment (CC0)."""
    return json.loads(AMOSTRA.read_text(encoding="utf-8"))


# ------------------------------------------------------------- tabela oficial


def test_tabela_de_decisao_cobre_todas_as_36_combinacoes() -> None:
    combinacoes = set(
        product(
            ("none", "poc", "active"),
            (False, True),
            ("partial", "total"),
            ("low", "medium", "high"),
        )
    )
    assert set(TABELA_DECISAO) == combinacoes
    assert len(TABELA_DECISAO) == 36


@pytest.mark.parametrize(
    ("linha", "pontos", "esperado"),
    [  # Linhas da tabela 9 do guia da CISA (nov/2022).
        (6, ("none", False, "total", "high"), "Track*"),
        (9, ("none", True, "partial", "high"), "Attend"),
        (17, ("poc", False, "total", "medium"), "Track*"),
        (25, ("active", False, "partial", "low"), "Track"),
        (29, ("active", False, "total", "medium"), "Attend"),
        (30, ("active", False, "total", "high"), "Act"),
        (31, ("active", True, "partial", "low"), "Attend"),
        (35, ("active", True, "total", "medium"), "Act"),
    ],
)
def test_linhas_do_guia(linha: int, pontos: tuple[Any, ...], esperado: str) -> None:
    assert decidir(*pontos) == esperado, f"linha {linha}"


def test_decisao_nunca_diminui_quando_o_cenario_piora() -> None:
    ordem = {"Track": 0, "Track*": 1, "Attend": 2, "Act": 3}
    for (e, a, t, m), d in TABELA_DECISAO.items():
        if m != "high":
            pior = "high" if m == "medium" else "medium"
            assert ordem[TABELA_DECISAO[(e, a, t, pior)]] >= ordem[d]


def test_missao_e_bem_estar() -> None:
    assert TABELA_MISSAO_BEM_ESTAR[("minimal", "minimal")] == "low"
    assert TABELA_MISSAO_BEM_ESTAR[("support", "material")] == "medium"
    assert TABELA_MISSAO_BEM_ESTAR[("essential", "minimal")] == "high"
    assert TABELA_MISSAO_BEM_ESTAR[("minimal", "irreversible")] == "high"


# ------------------------------------------------------------------ coletor


@pytest.mark.parametrize(
    ("cve", "caminho"),
    [
        ("CVE-2024-3400", "2024/3xxx/CVE-2024-3400.json"),
        ("CVE-2024-0012", "2024/0xxx/CVE-2024-0012.json"),
        ("CVE-2021-44228", "2021/44xxx/CVE-2021-44228.json"),
        ("CVE-2026-155117", "2026/155xxx/CVE-2026-155117.json"),
    ],
)
def test_url_do_registro(cve: str, caminho: str) -> None:
    assert url_do_registro(cve).endswith("/develop/" + caminho)


def test_url_rejeita_identificador_invalido() -> None:
    with pytest.raises(ValueError):
        url_do_registro("CVE-24-1/../../x")


def test_extrai_pontos_da_cisa(registro: dict[str, Any]) -> None:
    pontos = extrair_ssvc(registro)
    assert pontos is not None
    assert (pontos.exploracao, pontos.automatizavel, pontos.impacto_tecnico) == (
        "active",
        True,
        "total",
    )
    assert pontos.versao == "2.0.3"


def test_ignora_ssvc_que_nao_e_da_cisa(registro: dict[str, Any]) -> None:
    outro = copy.deepcopy(registro)
    for adp in outro["containers"]["adp"]:
        adp["providerMetadata"]["shortName"] = "OUTRO"
    assert extrair_ssvc(outro) is None


def test_valor_inesperado_e_rejeitado(registro: dict[str, Any]) -> None:
    errado = copy.deepcopy(registro)
    for adp in errado["containers"]["adp"]:
        for m in adp["metrics"]:
            if m["other"]["type"] == "ssvc":
                m["other"]["content"]["options"][0] = {"Exploitation": "talvez"}
    with pytest.raises(ValueError):
        extrair_ssvc(errado)


def _vuln(cve: str, dias_atras: int = 1) -> VulnerabilidadeExplorada:
    inclusao = HOJE - timedelta(days=dias_atras)
    return VulnerabilidadeExplorada(
        cve_id=cve,
        fornecedor="Palo Alto Networks",
        produto="PAN-OS",
        nome="Falha de teste",
        descricao="descrição",
        acao_requerida="Aplique a correção.",
        data_inclusao=inclusao,
        prazo=inclusao + timedelta(days=21),
        uso_ransomware_conhecido=False,
        triagem_forense=None,
        presente_no_catalogo=True,
        versao_catalogo="teste",
        primeira_coleta_em=AGORA,
        atualizado_em=AGORA,
    )


def test_coleta_grava_avaliadas_e_sem_avaliacao(
    fabrica: sessionmaker[Session], registro: dict[str, Any]
) -> None:
    with fabrica() as sessao:
        sessao.add_all(
            [_vuln("CVE-2024-3400"), _vuln("CVE-2019-0001", 3), _vuln("CVE-2020-0002", 5)]
        )
        sessao.commit()

    def responder(req: httpx2.Request) -> httpx2.Response:
        if req.url.path.endswith("CVE-2024-3400.json"):
            return httpx2.Response(200, json=registro)
        if req.url.path.endswith("CVE-2019-0001.json"):
            return httpx2.Response(404)
        return httpx2.Response(500)

    execucao = executar(fabrica, CisaVulnrichment(), cliente_falso(responder))
    assert execucao.status == "sucesso"
    assert (execucao.itens_lidos, execucao.itens_novos, execucao.itens_rejeitados) == (3, 2, 1)
    with fabrica() as sessao:
        avaliada = sessao.get(AvaliacaoSsvc, "CVE-2024-3400")
        assert avaliada is not None and avaliada.situacao == "avaliada"
        sem = sessao.get(AvaliacaoSsvc, "CVE-2019-0001")
        assert sem is not None and sem.situacao == "sem_avaliacao"
        assert sessao.get(AvaliacaoSsvc, "CVE-2020-0002") is None  # erro: tenta de novo depois
        # Sem nada vencido, só a CVE que deu erro volta para a fila.
        assert pendentes(sessao, datetime.now(UTC)) == ["CVE-2020-0002"]


def test_coleta_falha_se_nenhuma_consulta_funcionar(fabrica: sessionmaker[Session]) -> None:
    with fabrica() as sessao:
        sessao.add(_vuln("CVE-2024-3400"))
        sessao.commit()
    execucao = executar(fabrica, CisaVulnrichment(), cliente_falso(lambda _r: httpx2.Response(503)))
    assert execucao.status == "falha"


def test_fila_revisita_consultas_vencidas(fabrica: sessionmaker[Session]) -> None:
    agora = datetime(2026, 12, 20, tzinfo=UTC)
    with fabrica() as sessao:
        sessao.add_all([_vuln("CVE-2024-0001"), _vuln("CVE-2024-0002"), _vuln("CVE-2024-0003")])
        sessao.add_all(
            [
                AvaliacaoSsvc(
                    cve_id="CVE-2024-0001",
                    situacao="avaliada",
                    verificada_em=agora - timedelta(days=8),
                ),
                AvaliacaoSsvc(
                    cve_id="CVE-2024-0002",
                    situacao="avaliada",
                    verificada_em=agora - timedelta(days=2),
                ),
                AvaliacaoSsvc(
                    cve_id="CVE-2024-0003",
                    situacao="sem_avaliacao",
                    verificada_em=agora - timedelta(days=2),
                ),
            ]
        )
        sessao.commit()
        assert sorted(pendentes(sessao, agora)) == ["CVE-2024-0001", "CVE-2024-0003"]


# ---------------------------------------------------------------- API e painel


def _avaliacao(cve: str, automatizavel: bool, impacto: str) -> AvaliacaoSsvc:
    return AvaliacaoSsvc(
        cve_id=cve,
        situacao="avaliada",
        exploracao="active",
        automatizavel=automatizavel,
        impacto_tecnico=impacto,
        versao="2.0.3",
        avaliada_em=AGORA,
        verificada_em=AGORA,
    )


@pytest.fixture
def com_ssvc(fabrica: sessionmaker[Session]) -> sessionmaker[Session]:
    with fabrica() as sessao:
        sessao.add_all([_vuln("CVE-2026-0001"), _vuln("CVE-2026-0002"), _vuln("CVE-2026-0003")])
        sessao.add_all(
            [
                _avaliacao("CVE-2026-0001", True, "total"),  # médio: Act
                _avaliacao("CVE-2026-0002", False, "partial"),  # médio: Track; alto: Attend
            ]
        )
        sessao.commit()
    return fabrica


@pytest.fixture
def api(com_ssvc: sessionmaker[Session]) -> Iterator[TestClient]:
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with com_ssvc() as s:
            yield s

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    with TestClient(app) as cliente:
        yield cliente


def test_avaliar_sem_dados_devolve_none() -> None:
    assert avaliar(None, "medium", True) is None
    assert avaliar(AvaliacaoSsvc(cve_id="x", situacao="sem_avaliacao"), "high", True) is None


def test_exploracao_confirmada_pelo_kev_prevalece() -> None:
    antiga = _avaliacao("CVE-2026-0009", True, "total")
    antiga.exploracao = "none"  # análise da CISA anterior à inclusão no KEV
    no_kev = avaliar(antiga, "medium", exploracao_confirmada=True)
    assert no_kev is not None
    assert (no_kev.exploracao, no_kev.exploracao_cisa, no_kev.decisao) == ("active", "none", "Act")
    fora = avaliar(antiga, "medium", exploracao_confirmada=False)
    assert fora is not None and fora.decisao == "Track"


def test_filtro_usa_exploracao_confirmada(com_ssvc: sessionmaker[Session]) -> None:
    with com_ssvc() as sessao:
        avaliacao = sessao.get(AvaliacaoSsvc, "CVE-2026-0001")
        assert avaliacao is not None
        avaliacao.exploracao = "none"
        sessao.commit()
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with com_ssvc() as s:
            yield s

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    with TestClient(app) as cliente:
        corpo = cliente.get("/v1/vulnerabilidades/exploradas", params={"decisao": "Act"}).json()
    assert [i["cve_id"] for i in corpo["itens"]] == ["CVE-2026-0001"]
    assert corpo["itens"][0]["ssvc"]["exploracao_cisa"] == "none"


def test_api_mostra_decisao_para_o_perfil(api: TestClient) -> None:
    itens = api.get("/v1/vulnerabilidades/exploradas").json()["itens"]
    decisoes = {i["cve_id"]: (i["ssvc"] or {}).get("decisao") for i in itens}
    assert decisoes == {"CVE-2026-0001": "Act", "CVE-2026-0002": "Track", "CVE-2026-0003": None}

    alto = api.get("/v1/vulnerabilidades/exploradas", params={"missao": "high"}).json()["itens"]
    assert {i["cve_id"]: (i["ssvc"] or {}).get("decisao") for i in alto}[
        "CVE-2026-0002"
    ] == "Attend"


@pytest.mark.parametrize(
    ("params", "esperado"),
    [
        ({"decisao": "Act"}, ["CVE-2026-0001"]),
        ({"decisao": "Track"}, ["CVE-2026-0002"]),
        ({"decisao": "Attend", "missao": "high"}, ["CVE-2026-0002"]),
        ({"decisao": "sem_avaliacao"}, ["CVE-2026-0003"]),
        ({"decisao": "Track*"}, []),
    ],
)
def test_api_filtra_por_decisao(
    api: TestClient, params: dict[str, str], esperado: list[str]
) -> None:
    corpo = api.get("/v1/vulnerabilidades/exploradas", params=params).json()
    assert [i["cve_id"] for i in corpo["itens"]] == esperado
    assert corpo["total"] == len(esperado)


def test_api_rejeita_perfil_invalido(api: TestClient) -> None:
    assert (
        api.get("/v1/vulnerabilidades/exploradas", params={"missao": "maximo"}).status_code == 422
    )


def test_csv_traz_colunas_ssvc(api: TestClient) -> None:
    texto = api.get("/v1/vulnerabilidades/exploradas.csv").text
    linhas = {linha["cve_id"]: linha for linha in csv.DictReader(io.StringIO(texto))}
    assert linhas["CVE-2026-0001"]["ssvc_decisao"] == "Act"
    assert linhas["CVE-2026-0001"]["ssvc_missao"] == "medium"
    assert linhas["CVE-2026-0003"]["ssvc_decisao"] == ""


def test_painel_conta_decisoes_e_gera_cartao_act(com_ssvc: sessionmaker[Session]) -> None:
    with com_ssvc() as sessao:
        r = resumo(sessao, HOJE, "medium")
    contagem = {c.decisao: c.total for c in r.ssvc_30}
    assert contagem == {"Act": 1, "Attend": 0, "Track*": 0, "Track": 1, "sem_avaliacao": 1}
    cartao = next(c for c in r.cartoes if "SSVC" in c.titulo)
    assert cartao.evidencias == ["CVE-2026-0001"]
    assert cartao.filtro["decisao"] == "Act"
    assert cartao.filtro["missao"] == "medium"

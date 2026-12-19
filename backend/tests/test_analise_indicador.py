from collections.abc import Callable, Iterator
from dataclasses import replace
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from panpanzero import analise_indicador
from panpanzero.analise_indicador import analisar_indicador
from panpanzero.api_v1 import obter_cliente_http
from panpanzero.coleta import executar
from panpanzero.db import obter_sessao
from panpanzero.fontes.cisa_kev import CisaKev
from panpanzero.indicadores import IndicadorInvalidoError, TipoIndicador, identificar, rearmar
from panpanzero.main import create_app
from panpanzero.reputacao.internetdb import InternetDb
from tests.conftest import cliente_falso, servindo_json

# ------------------------------------------------------------------ identificação


@pytest.mark.parametrize(
    ("texto", "tipo", "valor"),
    [
        ("8.8.8.8", TipoIndicador.IP, "8.8.8.8"),
        ("  2606:4700:4700::1111 ", TipoIndicador.IP, "2606:4700:4700::1111"),
        ("Exemplo.COM.", TipoIndicador.DOMINIO, "exemplo.com"),
        ("login.banco.com.br", TipoIndicador.DOMINIO, "login.banco.com.br"),
        ("hxxps://mal[.]example[.]org/a", TipoIndicador.URL, "https://mal.example.org/a"),
        ("d41d8cd98f00b204e9800998ecf8427e", TipoIndicador.MD5, None),
        ("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", TipoIndicador.SHA1, None),
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            TipoIndicador.SHA256,
            None,
        ),
    ],
)
def test_identifica_o_tipo(texto: str, tipo: TipoIndicador, valor: str | None) -> None:
    indicador = identificar(texto)
    assert indicador.tipo == tipo
    assert indicador.valor == (valor or texto.strip().lower())


@pytest.mark.parametrize(
    "texto",
    ["", "   ", "192.168.0.10", "127.0.0.1", "10.1.2.3", "isto nao e nada", "abc123", "x" * 3000],
)
def test_recusa_o_que_nao_e_indicador_consultavel(texto: str) -> None:
    with pytest.raises(IndicadorInvalidoError):
        identificar(texto)


def test_rearmar() -> None:
    assert rearmar("hxxp://a[.]b(.)c/x") == "http://a.b.c/x"


# ------------------------------------------------------------------ InternetDB

RESPOSTA_SHODAN = {
    "cpes": ["cpe:/a:apache:http_server"],
    "hostnames": ["host.example.net"],
    "ip": "1.1.1.1",
    "ports": [443, 22],
    "tags": ["c2", "cloud"],
    "vulns": ["CVE-2026-20316", "CVE-2020-0001"],
}


def _shodan(status: int = 200, corpo: Any = None) -> httpx2.Client:
    return cliente_falso(lambda _r: httpx2.Response(status, json=corpo or RESPOSTA_SHODAN))


@pytest.fixture(autouse=True)
def _sem_cache() -> Iterator[None]:
    analise_indicador.limpar_cache()
    yield
    analise_indicador.limpar_cache()


def test_internetdb_interpreta_tags_de_risco() -> None:
    r = InternetDb().consultar(identificar("1.1.1.1"), _shodan())
    assert r.avaliacao == "suspeito"
    assert r.sinais == ["Shodan: servidor de comando e controle (C2)"]
    assert r.dados["portas"] == [22, 443]
    assert r.link == "https://www.shodan.io/host/1.1.1.1"


def test_internetdb_sem_tags_com_vulns_e_exposicao() -> None:
    corpo = {**RESPOSTA_SHODAN, "tags": ["cloud"]}
    assert InternetDb().consultar(identificar("8.8.8.8"), _shodan(corpo=corpo)).avaliacao == (
        "exposicao"
    )


def test_internetdb_404_e_sem_registro() -> None:
    cliente = _shodan(404, {"detail": "No information available"})
    assert InternetDb().consultar(identificar("8.8.8.8"), cliente).avaliacao == "sem_registro"


def test_internetdb_falha_de_rede_vira_erro() -> None:
    def falha(_r: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("sem rede")

    assert InternetDb().consultar(identificar("8.8.8.8"), cliente_falso(falha)).avaliacao == "erro"


# ------------------------------------------------------------------ análise completa


@pytest.fixture
def sessao(fabrica: sessionmaker[Session], catalogo_kev: dict[str, Any]) -> Iterator[Session]:
    with servindo_json(catalogo_kev) as cliente:
        executar(fabrica, CisaKev(), cliente)
    with fabrica() as s:
        yield s


def test_cruza_cves_do_ip_com_o_kev(sessao: Session) -> None:
    corpo = {**RESPOSTA_SHODAN, "tags": []}
    r = analisar_indicador("8.8.8.8", sessao, _shodan(corpo=corpo), {"x": InternetDb()})
    assert [c.cve_id for c in r.cves_exploradas] == ["CVE-2026-20316"]
    assert r.cves_exploradas[0].uso_ransomware_conhecido is True
    assert r.veredito.classificacao == "exposto"
    assert "CISA KEV" in r.veredito.resumo


def test_tags_de_risco_tornam_suspeito(sessao: Session) -> None:
    r = analisar_indicador("1.1.1.1", sessao, _shodan(), {"x": InternetDb()})
    assert r.veredito.classificacao == "suspeito"


def test_hash_sem_fonte_publica_fica_nao_verificado(sessao: Session) -> None:
    r = analisar_indicador(
        "d41d8cd98f00b204e9800998ecf8427e", sessao, _shodan(), {"x": InternetDb()}
    )
    assert r.veredito.classificacao == "nao_verificado"
    assert r.resultados == []
    assert r.fontes_nao_consultadas[0].motivo == "Não consulta este tipo de indicador."
    assert any("abuse.ch" in lim for lim in r.limitacoes)


def test_fonte_so_pessoal_nao_e_consultada_no_site_publico(sessao: Session) -> None:
    pessoal = InternetDb()
    pessoal.manifesto = replace(pessoal.manifesto, uso_publico=False)  # type: ignore[misc]
    r = analisar_indicador("8.8.8.8", sessao, _shodan(), {"x": pessoal})
    assert r.resultados == []
    assert "modo pessoal" in r.fontes_nao_consultadas[0].motivo


def test_cache_evita_consulta_repetida(sessao: Session) -> None:
    chamadas: list[str] = []

    def contar(requisicao: httpx2.Request) -> httpx2.Response:
        chamadas.append(str(requisicao.url))
        return httpx2.Response(200, json=RESPOSTA_SHODAN)

    cliente = cliente_falso(contar)
    for _ in range(3):
        analisar_indicador("8.8.8.8", sessao, cliente, {"x": InternetDb()})
    assert chamadas == ["https://internetdb.shodan.io/8.8.8.8"]


def test_erro_nao_fica_em_cache(sessao: Session) -> None:
    respostas: list[Callable[[httpx2.Request], httpx2.Response]] = [
        lambda _r: httpx2.Response(500),
        lambda _r: httpx2.Response(200, json=RESPOSTA_SHODAN),
    ]
    cliente = cliente_falso(lambda r: respostas.pop(0)(r))
    primeira = analisar_indicador("8.8.8.8", sessao, cliente, {"x": InternetDb()})
    segunda = analisar_indicador("8.8.8.8", sessao, cliente, {"x": InternetDb()})
    assert primeira.resultados[0].avaliacao == "erro"
    assert segunda.resultados[0].avaliacao == "suspeito"


# ------------------------------------------------------------------ API


@pytest.fixture
def api(fabrica: sessionmaker[Session]) -> Iterator[TestClient]:
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with fabrica() as s:
            yield s

    def cliente_de_teste() -> Iterator[httpx2.Client]:
        with _shodan() as c:
            yield c

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    app.dependency_overrides[obter_cliente_http] = cliente_de_teste
    with TestClient(app) as cliente:
        yield cliente


def test_api_consulta_ip(api: TestClient) -> None:
    resposta = api.get("/v1/analise/indicador", params={"valor": "1.1.1.1"})
    assert resposta.status_code == 200
    corpo = resposta.json()
    assert corpo["indicador"] == {"tipo": "ip", "valor": "1.1.1.1"}
    assert corpo["veredito"]["classificacao"] == "suspeito"
    assert corpo["resultados"][0]["fonte_id"] == "shodan-internetdb"


def test_api_recusa_ip_privado_com_explicacao(api: TestClient) -> None:
    resposta = api.get("/v1/analise/indicador", params={"valor": "192.168.1.1"})
    assert resposta.status_code == 422
    assert "privado" in resposta.json()["detail"]

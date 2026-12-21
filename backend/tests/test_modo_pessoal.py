"""Modo pessoal (ADR 0010): VirusTotal e AbuseIPDB, só para o dono, com as chaves dele."""

from collections.abc import Iterator
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from panpanzero import analise_indicador, contas
from panpanzero.api_v1 import obter_cliente_http
from panpanzero.config import get_settings
from panpanzero.db import obter_sessao
from panpanzero.indicadores import identificar
from panpanzero.main import create_app
from panpanzero.reputacao import abuseipdb, virustotal
from panpanzero.reputacao.abuseipdb import AbuseIpdb
from panpanzero.reputacao.limite import LimiteDeCota
from panpanzero.reputacao.virustotal import VirusTotal, id_da_url
from tests.conftest import cliente_falso
from tests.test_contas import DONO, SENHA, _auth, _convite, _dono_com_2fa

CHAVE_VT = "chave-vt-de-teste"
CHAVE_ABUSE = "chave-abuse-de-teste"


def _vt(stats: dict[str, int], **extras: Any) -> dict[str, Any]:
    return {
        "data": {
            "type": "file",
            "id": "a" * 64,
            "attributes": {
                "last_analysis_stats": stats,
                "reputation": -12,
                "last_analysis_date": 1_766_275_200,
                **extras,
            },
        }
    }


def _abuse(score: int, reports: int = 0, **extras: Any) -> dict[str, Any]:
    return {
        "data": {
            "ipAddress": "45.155.205.233",
            "abuseConfidenceScore": score,
            "totalReports": reports,
            "numDistinctUsers": min(reports, 3),
            "lastReportedAt": "2026-12-20T10:00:00+00:00" if reports else None,
            "isp": "Exemplo Telecom",
            "usageType": "Data Center/Web Hosting/Transit",
            "countryCode": "BR",
            "isTor": False,
            **extras,
        }
    }


@pytest.fixture(autouse=True)
def _chaves(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("PANPAN_VIRUSTOTAL_CHAVE", CHAVE_VT)
    monkeypatch.setenv("PANPAN_ABUSEIPDB_CHAVE", CHAVE_ABUSE)
    get_settings.cache_clear()
    virustotal.LIMITE.limpar()
    abuseipdb.LIMITE.limpar()
    analise_indicador.limpar_cache()
    contas.LIMITE.limpar()
    yield
    get_settings.cache_clear()
    virustotal.LIMITE.limpar()
    abuseipdb.LIMITE.limpar()
    analise_indicador.limpar_cache()
    contas.LIMITE.limpar()


# ------------------------------------------------------------------ VirusTotal


def test_vt_envia_a_chave_no_cabecalho_e_so_consulta() -> None:
    pedidos: list[httpx2.Request] = []

    def responder(pedido: httpx2.Request) -> httpx2.Response:
        pedidos.append(pedido)
        return httpx2.Response(200, json=_vt({"malicious": 40, "undetected": 30}))

    hash_ = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    r = VirusTotal().consultar(identificar(hash_), cliente_falso(responder))
    assert r.avaliacao == "malicioso"
    assert r.resumo == "40 de 70 motores classificam como malicioso."
    assert pedidos[0].method == "GET"
    assert str(pedidos[0].url) == f"https://www.virustotal.com/api/v3/files/{hash_}"
    assert pedidos[0].headers["x-apikey"] == CHAVE_VT
    assert CHAVE_VT not in r.model_dump_json()


@pytest.mark.parametrize(
    ("texto", "caminho"),
    [
        ("8.8.8.8", "ip_addresses/8.8.8.8"),
        ("exemplo.com", "domains/exemplo.com"),
        ("https://exemplo.com/a?b=1", f"urls/{id_da_url('https://exemplo.com/a?b=1')}"),
    ],
)
def test_vt_endereco_por_tipo(texto: str, caminho: str) -> None:
    urls: list[str] = []

    def responder(pedido: httpx2.Request) -> httpx2.Response:
        urls.append(str(pedido.url))
        return httpx2.Response(200, json=_vt({"harmless": 60, "undetected": 10}))

    r = VirusTotal().consultar(identificar(texto), cliente_falso(responder))
    assert urls == [f"https://www.virustotal.com/api/v3/{caminho}"]
    assert r.avaliacao == "sem_sinais"
    if texto == "8.8.8.8":
        assert r.link == "https://www.virustotal.com/gui/ip-address/8.8.8.8"
    else:
        assert r.link and r.link.startswith("https://www.virustotal.com/gui/search/")
        assert "/" not in r.link.removeprefix("https://www.virustotal.com/gui/search/")


def test_vt_id_da_url_e_base64_url_safe_sem_padding() -> None:
    assert id_da_url("http://www.virustotal.com/") == "aHR0cDovL3d3dy52aXJ1c3RvdGFsLmNvbS8"
    assert "=" not in id_da_url("https://a.example/?x")


def test_vt_poucas_deteccoes_sao_suspeitas() -> None:
    cliente = cliente_falso(lambda _r: httpx2.Response(200, json=_vt({"malicious": 1})))
    r = VirusTotal().consultar(identificar("exemplo.com"), cliente)
    assert r.avaliacao == "suspeito"
    assert "falso positivo" in r.resumo


def test_vt_mostra_detalhes_em_linguagem_simples() -> None:
    corpo = _vt({"malicious": 5, "undetected": 5}, meaningful_name="fatura.exe")
    r = VirusTotal().consultar(
        identificar("d41d8cd98f00b204e9800998ecf8427e"),
        cliente_falso(lambda _r: httpx2.Response(200, json=corpo)),
    )
    rotulos = {d.rotulo: d.valor for d in r.detalhes}
    assert rotulos["Motores"] == "5 malicioso(s), 0 suspeito(s), de 10"
    assert rotulos["Nome"] == "fatura.exe"
    assert rotulos["Última análise"] == "21/12/2025"


@pytest.mark.parametrize(
    ("status", "avaliacao", "trecho"),
    [
        (404, "sem_registro", "Nada foi enviado"),
        (401, "erro", "recusou a chave"),
        (429, "erro", "cota"),
        (503, "erro", "503"),
    ],
)
def test_vt_erros(status: int, avaliacao: str, trecho: str) -> None:
    cliente = cliente_falso(lambda _r: httpx2.Response(status, json={"error": {}}))
    r = VirusTotal().consultar(identificar("8.8.8.8"), cliente)
    assert r.avaliacao == avaliacao
    assert trecho in r.resumo


def test_vt_respeita_4_por_minuto_sem_chamar_a_fonte() -> None:
    chamadas: list[str] = []

    def responder(pedido: httpx2.Request) -> httpx2.Response:
        chamadas.append(str(pedido.url))
        return httpx2.Response(200, json=_vt({"harmless": 1}))

    cliente = cliente_falso(responder)
    resultados = [VirusTotal().consultar(identificar(f"8.8.8.{i}"), cliente) for i in range(1, 6)]
    assert len(chamadas) == 4
    assert resultados[-1].avaliacao == "erro"
    assert "por minuto" in resultados[-1].resumo


def test_limite_diario() -> None:
    limite = LimiteDeCota(por_minuto=None, por_dia=2)
    assert limite.reservar() is None
    assert limite.reservar() is None
    assert "diária" in (limite.reservar() or "")


# ------------------------------------------------------------------ AbuseIPDB


def test_abuseipdb_parametros_e_cabecalhos() -> None:
    pedidos: list[httpx2.Request] = []

    def responder(pedido: httpx2.Request) -> httpx2.Response:
        pedidos.append(pedido)
        return httpx2.Response(200, json=_abuse(100, 42))

    r = AbuseIpdb().consultar(identificar("45.155.205.233"), cliente_falso(responder))
    assert pedidos[0].url.params["ipAddress"] == "45.155.205.233"
    assert pedidos[0].url.params["maxAgeInDays"] == "90"
    assert pedidos[0].headers["Key"] == CHAVE_ABUSE
    assert pedidos[0].headers["Accept"] == "application/json"
    assert r.avaliacao == "malicioso"
    assert r.link == "https://www.abuseipdb.com/check/45.155.205.233"
    assert CHAVE_ABUSE not in r.model_dump_json()


@pytest.mark.parametrize(
    ("score", "reports", "avaliacao"),
    [(80, 10, "malicioso"), (30, 4, "suspeito"), (5, 2, "sem_sinais"), (0, 0, "sem_registro")],
)
def test_abuseipdb_faixas_de_confianca(score: int, reports: int, avaliacao: str) -> None:
    cliente = cliente_falso(lambda _r: httpx2.Response(200, json=_abuse(score, reports)))
    assert AbuseIpdb().consultar(identificar("45.155.205.233"), cliente).avaliacao == avaliacao


def test_abuseipdb_marca_tor() -> None:
    cliente = cliente_falso(lambda _r: httpx2.Response(200, json=_abuse(0, 0, isTor=True)))
    r = AbuseIpdb().consultar(identificar("45.155.205.233"), cliente)
    assert "Tor" in " ".join(r.sinais)


def test_abuseipdb_429() -> None:
    cliente = cliente_falso(lambda _r: httpx2.Response(429, json={"errors": []}))
    r = AbuseIpdb().consultar(identificar("45.155.205.233"), cliente)
    assert r.avaliacao == "erro"
    assert "cota" in r.resumo


# ------------------------------------------------------------------ API


def _roteador(pedido: httpx2.Request) -> httpx2.Response:
    host = pedido.url.host
    if host == "internetdb.shodan.io":
        return httpx2.Response(200, json={"ports": [443], "vulns": [], "tags": []})
    if host == "www.virustotal.com":
        return httpx2.Response(200, json=_vt({"malicious": 12, "undetected": 50}))
    if host == "api.abuseipdb.com":
        return httpx2.Response(200, json=_abuse(90, 30))
    raise AssertionError(f"saída inesperada para {host}")


@pytest.fixture
def api(fabrica: sessionmaker[Session]) -> Iterator[TestClient]:
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with fabrica() as s:
            yield s

    def http_de_teste() -> Iterator[httpx2.Client]:
        with cliente_falso(_roteador) as cliente:
            yield cliente

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    app.dependency_overrides[obter_cliente_http] = http_de_teste
    with TestClient(app) as cliente:
        yield cliente


def _ids(corpo: dict[str, Any]) -> list[str]:
    return [r["fonte_id"] for r in corpo["resultados"]]


def test_site_publico_nunca_usa_as_fontes_pessoais(api: TestClient) -> None:
    corpo = api.get("/v1/analise/indicador", params={"valor": "45.155.205.233"}).json()
    assert _ids(corpo) == ["shodan-internetdb"]
    motivos = {f["nome"]: f["motivo"] for f in corpo["fontes_nao_consultadas"]}
    assert "modo pessoal" in motivos["VirusTotal"]
    assert "modo pessoal" in motivos["AbuseIPDB"]


def test_dono_consulta_todas_as_fontes(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _segredo, _codigos = _dono_com_2fa(api, fabrica)
    resposta = api.get(
        "/v1/conta/analise/indicador", params={"valor": "45.155.205.233"}, headers=_auth(token)
    )
    assert resposta.status_code == 200
    assert resposta.headers["cache-control"] == "no-store"
    corpo = resposta.json()
    assert _ids(corpo) == ["shodan-internetdb", "virustotal", "abuseipdb"]
    assert corpo["veredito"]["classificacao"] == "malicioso"


def test_hash_no_modo_pessoal_vai_so_ao_virustotal(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    token, _s, _c = _dono_com_2fa(api, fabrica)
    corpo = api.get(
        "/v1/conta/analise/indicador",
        params={"valor": "d41d8cd98f00b204e9800998ecf8427e"},
        headers=_auth(token),
    ).json()
    assert _ids(corpo) == ["virustotal"]


def test_sem_chave_a_fonte_aparece_como_nao_configurada(
    api: TestClient, fabrica: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PANPAN_ABUSEIPDB_CHAVE", "")  # como o Compose passa quando falta
    get_settings.cache_clear()
    token, _s, _c = _dono_com_2fa(api, fabrica)
    corpo = api.get(
        "/v1/conta/analise/indicador", params={"valor": "45.155.205.233"}, headers=_auth(token)
    ).json()
    assert "abuseipdb" not in _ids(corpo)
    motivos = {f["nome"]: f["motivo"] for f in corpo["fontes_nao_consultadas"]}
    assert "não está configurada" in motivos["AbuseIPDB"]


def test_membro_e_anonimo_nao_usam_o_modo_pessoal(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    _dono_com_2fa(api, fabrica)
    convite = _convite(fabrica, "membro@exemplo.org")
    token = api.post(
        f"/v1/conta/convites/{convite}", json={"nome": "Membro", "senha": SENHA}
    ).json()["token"]
    params = {"valor": "45.155.205.233"}
    assert api.get("/v1/conta/analise/indicador", params=params).status_code == 401
    assert (
        api.get("/v1/conta/analise/indicador", params=params, headers=_auth(token)).status_code
        == 403
    )


def test_dono_sem_2fa_nao_usa_o_modo_pessoal(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    convite = _convite(fabrica, DONO, papel="dono")
    token = api.post(f"/v1/conta/convites/{convite}", json={"nome": "Dona", "senha": SENHA}).json()[
        "token"
    ]
    resposta = api.get(
        "/v1/conta/analise/indicador", params={"valor": "45.155.205.233"}, headers=_auth(token)
    )
    assert resposta.status_code == 403

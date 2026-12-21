"""Login com Google e GitHub (ADR 0009), com os provedores simulados: nada sai para a rede."""

import base64
import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx2
import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from panpanzero import contas
from panpanzero.api_v1 import obter_cliente_http
from panpanzero.config import get_settings
from panpanzero.db import obter_sessao
from panpanzero.main import create_app
from panpanzero.modelos import EstadoOAuth, VinculoOAuth

SENHA = "uma frase longa o bastante"
MEMBRO = "membro@exemplo.org"
GOOGLE_ID = "cliente-google-de-teste"
GITHUB_ID = "cliente-github-de-teste"


def _jwt(claims: dict[str, Any]) -> str:
    def parte(dados: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(dados).encode()).rstrip(b"=").decode()

    return f"{parte({'alg': 'RS256'})}.{parte(claims)}.assinatura"


@dataclass
class Simulador:
    """Faz o papel do Google e do GitHub. Ajuste os campos para cada cenário."""

    sujeito_google: str = "1234567890"
    id_github: int = 4242
    claims_extra: dict[str, Any] = field(default_factory=dict)
    nonce: str = ""
    desafio: str = ""
    pedidos: list[httpx2.Request] = field(default_factory=list)

    def __call__(self, pedido: httpx2.Request) -> httpx2.Response:
        self.pedidos.append(pedido)
        url = str(pedido.url)
        if url == "https://oauth2.googleapis.com/token":
            self._conferir_pkce(pedido)
            claims = {
                "iss": "https://accounts.google.com",
                "aud": GOOGLE_ID,
                "sub": self.sujeito_google,
                "email": "pessoa@gmail.com",
                "email_verified": True,
                "nonce": self.nonce,
                "exp": (datetime.now(UTC) + timedelta(minutes=5)).timestamp(),
            } | self.claims_extra
            return httpx2.Response(200, json={"id_token": _jwt(claims), "access_token": "x"})
        if url == "https://github.com/login/oauth/access_token":
            self._conferir_pkce(pedido)
            return httpx2.Response(200, json={"access_token": "gho_teste", "token_type": "bearer"})
        if url == "https://api.github.com/user":
            return httpx2.Response(200, json={"id": self.id_github, "login": "pessoa"})
        if url == "https://api.github.com/user/emails":
            return httpx2.Response(
                200,
                json=[
                    {"email": "outro@exemplo.org", "primary": False, "verified": True},
                    {"email": "pessoa@exemplo.org", "primary": True, "verified": True},
                ],
            )
        return httpx2.Response(404)

    def _conferir_pkce(self, pedido: httpx2.Request) -> None:
        corpo = parse_qs(pedido.content.decode())
        verificador = corpo["code_verifier"][0]
        calculado = (
            base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        assert calculado == self.desafio, "PKCE não confere"


@pytest.fixture(autouse=True)
def _provedores_configurados(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("PANPAN_GOOGLE_CLIENT_ID", GOOGLE_ID)
    monkeypatch.setenv("PANPAN_GOOGLE_CLIENT_SECRET", "segredo-google")
    monkeypatch.setenv("PANPAN_GITHUB_CLIENT_ID", GITHUB_ID)
    monkeypatch.setenv("PANPAN_GITHUB_CLIENT_SECRET", "segredo-github")
    monkeypatch.setenv("PANPAN_SITE_URL", "https://panpanzero.test")
    monkeypatch.delenv("PANPAN_OAUTH_SIMULADO_URL", raising=False)
    get_settings.cache_clear()
    contas.LIMITE.limpar()
    yield
    get_settings.cache_clear()
    contas.LIMITE.limpar()


@pytest.fixture
def simulador() -> Simulador:
    return Simulador()


@pytest.fixture
def api(fabrica: sessionmaker[Session], simulador: Simulador) -> Iterator[TestClient]:
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with fabrica() as s:
            yield s

    def http_de_teste() -> Iterator[httpx2.Client]:
        with httpx2.Client(transport=httpx2.MockTransport(simulador)) as cliente:
            yield cliente

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    app.dependency_overrides[obter_cliente_http] = http_de_teste
    with TestClient(app) as cliente:
        yield cliente


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _membro(api: TestClient, fabrica: sessionmaker[Session]) -> str:
    with fabrica() as sessao:
        convite = contas.criar_convite(sessao, MEMBRO)
        sessao.commit()
    resposta = api.post(f"/v1/conta/convites/{convite}", json={"nome": "Membro", "senha": SENHA})
    return str(resposta.json()["token"])


def _ida(simulador: Simulador, inicio: dict[str, str]) -> dict[str, str]:
    """Lê o endereço do provedor como o navegador faria e guarda nonce e PKCE."""
    url = urlparse(inicio["url"])
    parametros = {k: v[0] for k, v in parse_qs(url.query).items()}
    simulador.nonce = parametros.get("nonce", "")
    simulador.desafio = parametros["code_challenge"]
    assert parametros["state"] == inicio["estado"]
    return parametros


def _ligar(
    api: TestClient, simulador: Simulador, token: str, provedor: str, senha: str = SENHA
) -> None:
    inicio = api.post(
        f"/v1/conta/oauth/{provedor}/vincular", json={"senha": senha}, headers=_auth(token)
    ).json()
    _ida(simulador, inicio)
    fim = api.post(
        f"/v1/conta/oauth/{provedor}/concluir",
        json={"estado": inicio["estado"], "codigo": "codigo-do-provedor"},
    )
    assert fim.json() == {"finalidade": "vincular", "sessao": None}


def _entrar(api: TestClient, simulador: Simulador, provedor: str) -> httpx2.Response:
    inicio = api.post(f"/v1/conta/oauth/{provedor}/entrar").json()
    _ida(simulador, inicio)
    return api.post(
        f"/v1/conta/oauth/{provedor}/concluir",
        json={"estado": inicio["estado"], "codigo": "codigo-do-provedor"},
    )


# --------------------------------------------------------------- provedores


def test_lista_so_os_provedores_configurados(
    api: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert [p["nome"] for p in api.get("/v1/conta/oauth/provedores").json()] == [
        "google",
        "github",
    ]
    monkeypatch.delenv("PANPAN_GITHUB_CLIENT_SECRET")
    get_settings.cache_clear()
    assert [p["nome"] for p in api.get("/v1/conta/oauth/provedores").json()] == ["google"]
    assert api.post("/v1/conta/oauth/github/entrar").status_code == 404


def test_pedido_usa_pkce_state_e_retorno_fixo(api: TestClient, simulador: Simulador) -> None:
    google = _ida(simulador, api.post("/v1/conta/oauth/google/entrar").json())
    assert google["redirect_uri"] == "https://panpanzero.test/entrar/oauth/google/retorno"
    assert google["code_challenge_method"] == "S256"
    assert google["scope"] == "openid email profile"
    assert google["nonce"]
    github = _ida(simulador, api.post("/v1/conta/oauth/github/entrar").json())
    assert github["scope"] == "user:email"
    assert github["allow_signup"] == "false"


# --------------------------------------------------------- ligar e entrar


@pytest.mark.parametrize("provedor", ["google", "github"])
def test_ligar_e_depois_entrar(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador, provedor: str
) -> None:
    token = _membro(api, fabrica)
    _ligar(api, simulador, token, provedor)

    ligadas = api.get("/v1/conta/oauth/vinculos", headers=_auth(token)).json()
    assert [v["provedor"] for v in ligadas] == [provedor]
    esperado = "pessoa@gmail.com" if provedor == "google" else "pessoa@exemplo.org"
    assert ligadas[0]["email"] == esperado

    resposta = _entrar(api, simulador, provedor).json()
    assert resposta["finalidade"] == "entrar"
    assert resposta["sessao"]["estado"] == "ativa"
    eu = api.get("/v1/conta/eu", headers=_auth(resposta["sessao"]["token"])).json()
    assert eu["email"] == MEMBRO


def test_conta_nao_ligada_nao_entra_nem_cria_conta(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    """Cadastro só por convite: o provedor não cria contas nem casa pelo e-mail."""
    _membro(api, fabrica)
    resposta = _entrar(api, simulador, "google")
    assert resposta.status_code == 403
    assert "Minha conta" in resposta.json()["detail"]


def test_ligar_exige_senha(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    token = _membro(api, fabrica)
    errada = api.post(
        "/v1/conta/oauth/google/vincular",
        json={"senha": "senha errada de propósito"},
        headers=_auth(token),
    )
    assert errada.status_code == 401
    assert api.post("/v1/conta/oauth/google/vincular", json={"senha": SENHA}).status_code == 401


def test_quem_tem_2fa_ainda_precisa_do_codigo(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    token = _membro(api, fabrica)
    segredo = api.post("/v1/conta/2fa/iniciar", headers=_auth(token)).json()["segredo"]
    api.post(
        "/v1/conta/2fa/confirmar", json={"codigo": pyotp.TOTP(segredo).now()}, headers=_auth(token)
    )
    inicio = api.post(
        "/v1/conta/oauth/github/vincular",
        json={
            "senha": SENHA,
            "codigo": pyotp.TOTP(segredo).at(datetime.now(UTC) + timedelta(seconds=30)),
        },
        headers=_auth(token),
    ).json()
    _ida(simulador, inicio)
    api.post("/v1/conta/oauth/github/concluir", json={"estado": inicio["estado"], "codigo": "c"})

    sessao = _entrar(api, simulador, "github").json()["sessao"]
    assert sessao["estado"] == "pendente_2fa"
    assert api.get("/v1/conta/eu", headers=_auth(sessao["token"])).status_code == 401


def test_state_e_de_uso_unico_e_do_mesmo_provedor(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    token = _membro(api, fabrica)
    _ligar(api, simulador, token, "google")
    inicio = api.post("/v1/conta/oauth/google/entrar").json()
    _ida(simulador, inicio)
    corpo = {"estado": inicio["estado"], "codigo": "c"}
    trocado = api.post("/v1/conta/oauth/github/concluir", json=corpo)
    assert trocado.status_code == 400
    # A tentativa com o provedor errado já consumiu o pedido.
    assert api.post("/v1/conta/oauth/google/concluir", json=corpo).status_code == 400
    inventado = api.post("/v1/conta/oauth/google/concluir", json={"estado": "x", "codigo": "c"})
    assert inventado.status_code == 400


def test_state_expira_em_10_minutos(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    inicio = api.post("/v1/conta/oauth/google/entrar").json()
    with fabrica() as sessao:
        registro = sessao.scalars(select(EstadoOAuth)).one()
        registro.expira_em = datetime.now(UTC) - timedelta(seconds=1)
        sessao.commit()
    resposta = api.post(
        "/v1/conta/oauth/google/concluir", json={"estado": inicio["estado"], "codigo": "c"}
    )
    assert resposta.status_code == 400


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://impostor.example"},
        {"aud": "outro-cliente"},
        {"exp": (datetime.now(UTC) - timedelta(minutes=1)).timestamp()},
        {"nonce": "nonce-de-outro-pedido"},
    ],
)
def test_id_token_do_google_e_conferido(
    api: TestClient,
    fabrica: sessionmaker[Session],
    simulador: Simulador,
    claims: dict[str, Any],
) -> None:
    token = _membro(api, fabrica)
    _ligar(api, simulador, token, "google")
    simulador.claims_extra = claims
    assert _entrar(api, simulador, "google").status_code == 502


def test_email_nao_verificado_nao_e_guardado(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    token = _membro(api, fabrica)
    simulador.claims_extra = {"email_verified": False}
    _ligar(api, simulador, token, "google")
    assert api.get("/v1/conta/oauth/vinculos", headers=_auth(token)).json()[0]["email"] is None


def test_conta_externa_so_liga_a_um_usuario(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    token = _membro(api, fabrica)
    _ligar(api, simulador, token, "github")
    with fabrica() as sessao:
        convite = contas.criar_convite(sessao, "segundo@exemplo.org")
        sessao.commit()
    outro = api.post(
        f"/v1/conta/convites/{convite}", json={"nome": "Segundo", "senha": SENHA}
    ).json()["token"]
    inicio = api.post(
        "/v1/conta/oauth/github/vincular", json={"senha": SENHA}, headers=_auth(outro)
    ).json()
    _ida(simulador, inicio)
    resposta = api.post(
        "/v1/conta/oauth/github/concluir", json={"estado": inicio["estado"], "codigo": "c"}
    )
    assert resposta.status_code == 409


def test_desligar_e_exportar(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    token = _membro(api, fabrica)
    _ligar(api, simulador, token, "google")
    exportado = api.get("/v1/conta/exportar", headers=_auth(token)).json()
    assert exportado["contas_ligadas"][0]["provedor"] == "google"
    assert "sujeito" not in exportado["contas_ligadas"][0]

    assert api.post("/v1/conta/oauth/google/desvincular", headers=_auth(token)).status_code == 204
    assert api.get("/v1/conta/oauth/vinculos", headers=_auth(token)).json() == []
    assert _entrar(api, simulador, "google").status_code == 403


def test_redefinir_acesso_e_excluir_desligam_as_contas(
    api: TestClient, fabrica: sessionmaker[Session], simulador: Simulador
) -> None:
    token = _membro(api, fabrica)
    _ligar(api, simulador, token, "google")
    with fabrica() as sessao:
        link = contas.criar_convite(sessao, MEMBRO, tipo="redefinicao")
        sessao.commit()
    nova = api.post(f"/v1/conta/convites/{link}", json={"senha": SENHA + "!"}).json()["token"]
    with fabrica() as sessao:
        assert sessao.scalars(select(VinculoOAuth)).all() == []

    _ligar(api, simulador, nova, "github", senha=SENHA + "!")
    api.post("/v1/conta/excluir", json={"senha": SENHA + "!"}, headers=_auth(nova))
    with fabrica() as sessao:
        assert sessao.scalars(select(VinculoOAuth)).all() == []


def test_simulador_local_nunca_vale_em_producao(monkeypatch: pytest.MonkeyPatch) -> None:
    from panpanzero import oauth

    monkeypatch.setenv("PANPAN_OAUTH_SIMULADO_URL", "http://127.0.0.1:9999")
    get_settings.cache_clear()
    assert oauth.provedor("github").api == "http://127.0.0.1:9999/github/api"
    monkeypatch.setenv("PANPAN_ENVIRONMENT", "production")
    get_settings.cache_clear()
    assert oauth.provedor("github").api == "https://api.github.com"
    assert oauth.provedor("google").autorizar.startswith("https://accounts.google.com/")

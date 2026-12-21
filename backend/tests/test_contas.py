from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from panpanzero import contas
from panpanzero.admin import main as admin
from panpanzero.db import obter_sessao
from panpanzero.main import create_app
from panpanzero.modelos import SessaoUsuario, Usuario

SENHA = "uma frase longa o bastante"
DONO = "dono@exemplo.org"
MEMBRO = "membro@exemplo.org"


@pytest.fixture(autouse=True)
def _limpar_limites() -> Iterator[None]:
    contas.LIMITE.limpar()
    yield
    contas.LIMITE.limpar()


@pytest.fixture
def api(fabrica: sessionmaker[Session]) -> Iterator[TestClient]:
    app = create_app()

    def sessao_de_teste() -> Iterator[Session]:
        with fabrica() as s:
            yield s

    app.dependency_overrides[obter_sessao] = sessao_de_teste
    with TestClient(app) as cliente:
        yield cliente


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _convite(fabrica: sessionmaker[Session], email: str, papel: str = "membro") -> str:
    with fabrica() as sessao:
        token = contas.criar_convite(sessao, email, papel=papel)
        sessao.commit()
    return token


def _codigo(segredo: str, deslocamento: int = 0) -> str:
    totp = pyotp.TOTP(segredo)
    return totp.generate_otp(totp.timecode(datetime.now(UTC)) + deslocamento)


def _dono_com_2fa(api: TestClient, fabrica: sessionmaker[Session]) -> tuple[str, str, list[str]]:
    """Cria o dono pelo convite, ativa o 2FA. Devolve (token, segredo, códigos)."""
    token_convite = _convite(fabrica, DONO, papel="dono")
    token = api.post(
        f"/v1/conta/convites/{token_convite}", json={"nome": "Dona", "senha": SENHA}
    ).json()["token"]
    segredo = api.post("/v1/conta/2fa/iniciar", headers=_auth(token)).json()["segredo"]
    codigos = api.post(
        "/v1/conta/2fa/confirmar", json={"codigo": _codigo(segredo)}, headers=_auth(token)
    ).json()["codigos_recuperacao"]
    return token, segredo, codigos


# ------------------------------------------------------------------ dono


def test_dono_precisa_ativar_2fa_antes_de_usar_a_conta(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    convite = _convite(fabrica, DONO, papel="dono")
    assert api.get(f"/v1/conta/convites/{convite}").json()["papel"] == "dono"
    token = api.post(f"/v1/conta/convites/{convite}", json={"nome": "Dona", "senha": SENHA}).json()[
        "token"
    ]

    eu = api.get("/v1/conta/eu", headers=_auth(token)).json()
    assert eu["precisa_ativar_2fa"] is True
    bloqueado = api.put("/v1/conta/preferencias", json={"missao": "high"}, headers=_auth(token))
    assert bloqueado.status_code == 403

    inicio = api.post("/v1/conta/2fa/iniciar", headers=_auth(token)).json()
    assert inicio["uri"].startswith("otpauth://totp/")
    assert inicio["qr_data_uri"].startswith("data:image/svg+xml")
    errado = api.post("/v1/conta/2fa/confirmar", json={"codigo": "000000"}, headers=_auth(token))
    assert errado.status_code == 400
    codigos = api.post(
        "/v1/conta/2fa/confirmar",
        json={"codigo": _codigo(inicio["segredo"])},
        headers=_auth(token),
    ).json()["codigos_recuperacao"]
    assert len(codigos) == contas.CODIGOS_RECUPERACAO

    ok = api.put("/v1/conta/preferencias", json={"missao": "high"}, headers=_auth(token))
    assert ok.json()["preferencias"] == {"missao": "high"}


def test_convite_e_de_uso_unico(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    convite = _convite(fabrica, DONO, papel="dono")
    assert api.post(f"/v1/conta/convites/{convite}", json={"nome": "A", "senha": SENHA}).is_success
    repetido = api.post(f"/v1/conta/convites/{convite}", json={"nome": "B", "senha": SENHA})
    assert repetido.status_code == 404


def test_segredo_2fa_fica_cifrado(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    _, segredo, _ = _dono_com_2fa(api, fabrica)
    with fabrica() as sessao:
        usuario = sessao.scalars(select(Usuario)).one()
        assert usuario.totp_segredo_cifrado
        assert segredo not in usuario.totp_segredo_cifrado
        assert usuario.senha_hash and usuario.senha_hash.startswith("$argon2id$")


# ------------------------------------------------------------------ entrar


def test_entrar_com_2fa_e_codigo_nao_pode_ser_reutilizado(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    _, segredo, _ = _dono_com_2fa(api, fabrica)
    passo1 = api.post("/v1/conta/entrar", json={"email": DONO.upper(), "senha": SENHA}).json()
    assert passo1["estado"] == "pendente_2fa"
    # O token do desafio não abre a conta.
    assert api.get("/v1/conta/eu", headers=_auth(passo1["token"])).status_code == 401

    # O código usado na ativação já foi gasto; o do próximo passo vale.
    reutilizado = api.post(
        "/v1/conta/entrar/2fa", json={"codigo": _codigo(segredo)}, headers=_auth(passo1["token"])
    )
    assert reutilizado.status_code == 401
    passo2 = api.post(
        "/v1/conta/entrar/2fa",
        json={"codigo": _codigo(segredo, 1)},
        headers=_auth(passo1["token"]),
    ).json()
    assert passo2["estado"] == "ativa"
    assert api.get("/v1/conta/eu", headers=_auth(passo2["token"])).json()["email"] == DONO


def test_codigo_de_recuperacao_vale_uma_vez(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    _, _, codigos = _dono_com_2fa(api, fabrica)
    for esperado in (200, 401):
        desafio = api.post("/v1/conta/entrar", json={"email": DONO, "senha": SENHA}).json()
        resposta = api.post(
            "/v1/conta/entrar/2fa", json={"codigo": codigos[0]}, headers=_auth(desafio["token"])
        )
        assert resposta.status_code == esperado


def test_senha_errada_e_bloqueio(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    _dono_com_2fa(api, fabrica)
    inexistente = api.post("/v1/conta/entrar", json={"email": "x@y.org", "senha": SENHA})
    errada = api.post("/v1/conta/entrar", json={"email": DONO, "senha": "outra senha qualquer"})
    assert inexistente.status_code == errada.status_code == 401
    assert inexistente.json()["detail"] == errada.json()["detail"]  # não revela se a conta existe
    for _ in range(4):
        api.post("/v1/conta/entrar", json={"email": DONO, "senha": "errada errada errada"})
    bloqueada = api.post("/v1/conta/entrar", json={"email": DONO, "senha": SENHA})
    assert bloqueada.status_code == 429


def test_sessao_expira_por_inatividade(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _, _ = _dono_com_2fa(api, fabrica)
    with fabrica() as sessao:
        registro = sessao.get(SessaoUsuario, contas.hash_token(token))
        assert registro is not None
        registro.ultimo_uso_em = datetime.now(UTC) - contas.SESSAO_INATIVIDADE - timedelta(1)
        sessao.commit()
    assert api.get("/v1/conta/eu", headers=_auth(token)).status_code == 401


def test_sair_encerra_a_sessao(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _, _ = _dono_com_2fa(api, fabrica)
    assert api.post("/v1/conta/sair", headers=_auth(token)).status_code == 204
    assert api.get("/v1/conta/eu", headers=_auth(token)).status_code == 401


# ----------------------------------------------------------- membros e regras


@pytest.mark.parametrize(
    ("senha", "mensagem"),
    [("curta demais", "pelo menos 15"), ("x" * 129, "no máximo 128"), (MEMBRO, "seu e-mail")],
)
def test_politica_de_senha(
    api: TestClient, fabrica: sessionmaker[Session], senha: str, mensagem: str
) -> None:
    convite = _convite(fabrica, MEMBRO)
    resposta = api.post(f"/v1/conta/convites/{convite}", json={"nome": "M", "senha": senha})
    assert resposta.status_code in (400, 422)
    if resposta.status_code == 400:
        assert mensagem in resposta.json()["detail"]


def test_dono_convida_e_gerencia_membros(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    dono, _, _ = _dono_com_2fa(api, fabrica)
    link = api.post("/v1/conta/convites", json={"email": MEMBRO}, headers=_auth(dono)).json()
    token_convite = link["caminho"].removeprefix("/convite/")
    membro = api.post(
        f"/v1/conta/convites/{token_convite}", json={"nome": "Membro", "senha": SENHA}
    ).json()["token"]

    # Membro não precisa de 2FA, mas não administra.
    assert api.get("/v1/conta/eu", headers=_auth(membro)).json()["precisa_ativar_2fa"] is False
    assert api.get("/v1/conta/membros", headers=_auth(membro)).status_code == 403
    assert (
        api.post("/v1/conta/convites", json={"email": "z@z.org"}, headers=_auth(membro)).status_code
        == 403
    )

    nomes = [m["email"] for m in api.get("/v1/conta/membros", headers=_auth(dono)).json()]
    assert nomes == [DONO, MEMBRO]
    duplicado = api.post("/v1/conta/convites", json={"email": MEMBRO}, headers=_auth(dono))
    assert duplicado.status_code == 400

    # Redefinir acesso: senha nova e todas as sessões encerradas.
    link = api.post(
        "/v1/conta/membros/redefinir", json={"email": MEMBRO}, headers=_auth(dono)
    ).json()
    token_redef = link["caminho"].removeprefix("/convite/")
    assert api.get(f"/v1/conta/convites/{token_redef}").json()["tipo"] == "redefinicao"
    nova = "outra frase longa o bastante"
    assert api.post(f"/v1/conta/convites/{token_redef}", json={"senha": nova}).is_success
    assert api.get("/v1/conta/eu", headers=_auth(membro)).status_code == 401
    assert api.post("/v1/conta/entrar", json={"email": MEMBRO, "senha": nova}).is_success

    remover = api.post("/v1/conta/membros/remover", json={"email": MEMBRO}, headers=_auth(dono))
    assert remover.status_code == 204
    assert api.post("/v1/conta/entrar", json={"email": MEMBRO, "senha": nova}).status_code == 401


def test_exportar_dados(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _, _ = _dono_com_2fa(api, fabrica)
    resposta = api.get("/v1/conta/exportar", headers=_auth(token))
    assert "attachment" in resposta.headers["content-disposition"]
    dados = resposta.json()
    assert dados["conta"]["email"] == DONO
    assert len(dados["sessoes"]) == 1
    texto = resposta.text
    assert "argon2" not in texto and "totp_segredo" not in texto


def test_excluir_conta(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    dono, segredo, _ = _dono_com_2fa(api, fabrica)
    unico = api.post(
        "/v1/conta/excluir",
        json={"senha": SENHA, "codigo": _codigo(segredo, 1)},
        headers=_auth(dono),
    )
    assert unico.status_code == 400  # o único dono não pode sumir

    convite = _convite(fabrica, MEMBRO)
    membro = api.post(f"/v1/conta/convites/{convite}", json={"nome": "M", "senha": SENHA}).json()[
        "token"
    ]
    sem_senha = api.post("/v1/conta/excluir", json={"senha": "errada"}, headers=_auth(membro))
    assert sem_senha.status_code == 401
    assert (
        api.post("/v1/conta/excluir", json={"senha": SENHA}, headers=_auth(membro)).status_code
        == 204
    )
    with fabrica() as sessao:
        assert sessao.scalars(select(Usuario).where(Usuario.email == MEMBRO)).first() is None


def test_trocar_senha_encerra_outras_sessoes(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    convite = _convite(fabrica, MEMBRO)
    atual = api.post(f"/v1/conta/convites/{convite}", json={"nome": "M", "senha": SENHA}).json()[
        "token"
    ]
    outra = api.post("/v1/conta/entrar", json={"email": MEMBRO, "senha": SENHA}).json()["token"]
    nova = "senha nova e bem comprida"
    resposta = api.post(
        "/v1/conta/senha",
        json={"senha_atual": SENHA, "senha_nova": nova},
        headers=_auth(atual),
    )
    assert resposta.status_code == 204
    assert api.get("/v1/conta/eu", headers=_auth(atual)).is_success
    assert api.get("/v1/conta/eu", headers=_auth(outra)).status_code == 401


# -------------------------------------------------------------------- CLI


def test_comando_criar_dono(
    fabrica: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("panpanzero.admin.fabrica_sessoes", lambda: fabrica)
    assert admin(["criar-dono", DONO, "--site", "https://panpanzero.com.br/"]) == 0
    saida = capsys.readouterr().out
    assert "https://panpanzero.com.br/convite/" in saida
    token = saida.strip().rsplit("/", 1)[-1]
    with fabrica() as sessao:
        assert contas.convite_valido(sessao, token).papel == "dono"
    assert admin(["redefinir-acesso", "ninguem@exemplo.org"]) == 1


def test_producao_exige_chave_secreta(monkeypatch: pytest.MonkeyPatch) -> None:
    from panpanzero.config import get_settings

    monkeypatch.setenv("PANPAN_ENVIRONMENT", "production")
    monkeypatch.delenv("PANPAN_CHAVE_SECRETA", raising=False)
    get_settings.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="PANPAN_CHAVE_SECRETA"):
            create_app()
    finally:
        get_settings.cache_clear()

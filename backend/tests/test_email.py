"""E-mail por SMTP (ADR 0011): convites, redefinição e avisos de segurança."""

import smtplib
import ssl
from collections.abc import Iterator
from email.message import EmailMessage
from typing import Any, ClassVar

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from panpanzero import contas, email_envio
from panpanzero.config import get_settings
from panpanzero.db import obter_sessao
from panpanzero.main import create_app
from tests.test_contas import DONO, MEMBRO, SENHA, _auth, _codigo, _convite, _dono_com_2fa


class ServidorFalso:
    """Faz o papel do smtplib.SMTP: guarda o que seria enviado, sem sair para a rede."""

    enviadas: ClassVar[list[EmailMessage]] = []
    eventos: ClassVar[list[str]] = []
    falhar = False

    def __init__(self, host: str, porta: int, **_: Any) -> None:
        ServidorFalso.eventos.append(f"conectar {host}:{porta}")

    def __enter__(self) -> "ServidorFalso":
        return self

    def __exit__(self, *_: Any) -> None:
        ServidorFalso.eventos.append("sair")

    def starttls(self, context: ssl.SSLContext) -> None:
        assert context.verify_mode == ssl.CERT_REQUIRED
        ServidorFalso.eventos.append("starttls")

    def login(self, usuario: str, senha: str) -> None:
        ServidorFalso.eventos.append(f"login {usuario}:{senha}")

    def send_message(self, mensagem: EmailMessage) -> None:
        if ServidorFalso.falhar:
            raise smtplib.SMTPRecipientsRefused({})
        ServidorFalso.enviadas.append(mensagem)


@pytest.fixture(autouse=True)
def _smtp(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("PANPAN_SMTP_HOST", "email-smtp.sa-east-1.amazonaws.com")
    monkeypatch.setenv("PANPAN_SMTP_USUARIO", "usuario-smtp")
    monkeypatch.setenv("PANPAN_SMTP_SENHA", "senha-smtp")
    monkeypatch.setenv("PANPAN_SITE_URL", "https://panpanzero.test")
    monkeypatch.setenv("PANPAN_EMAIL_CONTATO", "contato@exemplo.org")
    monkeypatch.setattr(smtplib, "SMTP", ServidorFalso)
    monkeypatch.setattr(smtplib, "SMTP_SSL", ServidorFalso)
    ServidorFalso.enviadas, ServidorFalso.eventos, ServidorFalso.falhar = [], [], False
    get_settings.cache_clear()
    contas.LIMITE.limpar()
    yield
    get_settings.cache_clear()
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


def _corpo(mensagem: EmailMessage) -> str:
    return str(mensagem.get_content())


def _para(destino: str) -> list[EmailMessage]:
    return [m for m in ServidorFalso.enviadas if m["To"] == destino]


# ------------------------------------------------------------------ envio


def test_envia_com_starttls_e_login() -> None:
    assert email_envio.enviar("a@exemplo.org", "Assunto", "Olá")
    assert ServidorFalso.eventos == [
        "conectar email-smtp.sa-east-1.amazonaws.com:587",
        "starttls",
        "login usuario-smtp:senha-smtp",
        "sair",
    ]
    mensagem = ServidorFalso.enviadas[0]
    assert mensagem["From"] == "Pan-Pan Zero <no-reply@panpanzero.com.br>"
    assert mensagem["Auto-Submitted"] == "auto-generated"
    assert "Dúvidas: contato@exemplo.org" in _corpo(mensagem)


def test_porta_465_usa_tls_direto(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PANPAN_SMTP_PORTA", "465")
    get_settings.cache_clear()
    assert email_envio.enviar("a@exemplo.org", "Assunto", "Olá")
    assert "starttls" not in ServidorFalso.eventos


def test_sem_configuracao_nao_envia(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PANPAN_SMTP_HOST", "")  # como o Compose passa quando falta
    get_settings.cache_clear()
    assert not email_envio.configurado()
    assert not email_envio.enviar("a@exemplo.org", "Assunto", "Olá")
    assert ServidorFalso.eventos == []


def test_falha_vira_false_e_log_sem_endereco(caplog: pytest.LogCaptureFixture) -> None:
    ServidorFalso.falhar = True
    assert not email_envio.enviar("segredo@exemplo.org", "Assunto", "Olá")
    assert "segredo@exemplo.org" not in caplog.text
    assert "senha-smtp" not in caplog.text


def test_cabecalho_com_quebra_de_linha_e_recusado() -> None:
    assert not email_envio.enviar("a@exemplo.org\nBcc: b@exemplo.org", "Assunto", "Olá")
    assert ServidorFalso.enviadas == []


# ------------------------------------------------------------------ convites


def test_convite_vai_por_email(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _s, _c = _dono_com_2fa(api, fabrica)
    corpo = api.post("/v1/conta/convites", json={"email": MEMBRO}, headers=_auth(token)).json()
    assert corpo["email_enviado"] is True
    mensagem = _para(MEMBRO)[0]
    assert mensagem["Subject"] == "Pan-Pan Zero: você recebeu um convite"
    assert f"https://panpanzero.test{corpo['caminho']}" in _corpo(mensagem)


def test_sem_smtp_o_link_continua_para_copiar(
    api: TestClient, fabrica: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    token, _s, _c = _dono_com_2fa(api, fabrica)
    monkeypatch.delenv("PANPAN_SMTP_HOST")
    get_settings.cache_clear()
    corpo = api.post("/v1/conta/convites", json={"email": MEMBRO}, headers=_auth(token)).json()
    assert corpo["email_enviado"] is False
    assert corpo["caminho"].startswith("/convite/")


def test_falha_no_envio_nao_impede_o_convite(
    api: TestClient, fabrica: sessionmaker[Session]
) -> None:
    token, _s, _c = _dono_com_2fa(api, fabrica)
    ServidorFalso.falhar = True
    resposta = api.post("/v1/conta/convites", json={"email": MEMBRO}, headers=_auth(token))
    assert resposta.status_code == 200
    assert resposta.json()["email_enviado"] is False


def test_redefinicao_vai_por_email(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _s, _c = _dono_com_2fa(api, fabrica)
    convite = _convite(fabrica, MEMBRO)
    api.post(f"/v1/conta/convites/{convite}", json={"nome": "Membro", "senha": SENHA})
    corpo = api.post(
        "/v1/conta/membros/redefinir", json={"email": MEMBRO}, headers=_auth(token)
    ).json()
    assert corpo["email_enviado"] is True
    assert _para(MEMBRO)[-1]["Subject"] == "Pan-Pan Zero: redefina o seu acesso"


# ------------------------------------------------------------------ avisos


def _assuntos(destino: str) -> list[str]:
    return [_corpo(m).splitlines()[0] for m in _para(destino)]


def test_avisos_de_seguranca(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, segredo, _c = _dono_com_2fa(api, fabrica)
    assert _assuntos(DONO) == ["A verificação em duas etapas foi ativada na sua conta."]

    nova = SENHA + " nova"
    api.post(
        "/v1/conta/senha",
        json={"senha_atual": SENHA, "senha_nova": nova},
        headers=_auth(token),
    )
    api.post(
        "/v1/conta/2fa/codigos",
        json={"senha": nova, "codigo": _codigo(segredo, 1)},
        headers=_auth(token),
    )
    assert _assuntos(DONO)[1:] == [
        "A senha da sua conta foi trocada.",
        "Novos códigos de recuperação foram gerados. Os antigos não valem mais.",
    ]
    assert all("Se não foi você" in _corpo(m) for m in _para(DONO))


def test_senha_errada_nao_gera_aviso(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _s, _c = _dono_com_2fa(api, fabrica)
    antes = len(ServidorFalso.enviadas)
    api.post(
        "/v1/conta/senha",
        json={"senha_atual": "errada errada errada", "senha_nova": SENHA + " x"},
        headers=_auth(token),
    )
    assert len(ServidorFalso.enviadas) == antes


def test_remover_membro_avisa_a_pessoa(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token, _s, _c = _dono_com_2fa(api, fabrica)
    convite = _convite(fabrica, MEMBRO)
    api.post(f"/v1/conta/convites/{convite}", json={"nome": "Membro", "senha": SENHA})
    api.post("/v1/conta/membros/remover", json={"email": MEMBRO}, headers=_auth(token))
    assert _assuntos(MEMBRO)[-1].startswith("O dono da instalação removeu a sua conta")

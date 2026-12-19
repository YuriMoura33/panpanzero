import base64
import hashlib
from email.message import EmailMessage
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from panpanzero import api_v1
from panpanzero.analise_email import EmailInvalidoError, analisar, desarmar, dominio_base
from panpanzero.main import create_app

AMOSTRAS = Path(__file__).parent / "amostras"


def _ler(nome: str) -> bytes:
    return (AMOSTRAS / nome).read_bytes()


def _codigos(dados: bytes) -> set[str]:
    return {s.codigo for s in analisar(dados).sinais}


def test_phishing_e_classificado_como_provavelmente_malicioso() -> None:
    r = analisar(_ler("email_phishing.eml"))

    assert r.veredito.classificacao == "provavelmente_malicioso"
    assert r.veredito.pontuacao == 100
    assert {
        "dmarc_falhou",
        "spf_falhou",
        "dkim_ausente",
        "nome_imita_endereco",
        "responder_para_divergente",
        "retorno_divergente",
        "link_disfarcado",
        "link_para_ip",
        "link_punycode",
        "formulario",
        "anexo_perigoso",
        "extensao_dupla",
    } <= {s.codigo for s in r.sinais}
    assert r.sinais[0].severidade == "alta"  # os mais graves primeiro
    assert r.assunto == "Sua conta será bloqueada hoje"
    assert "DMARC falhou" in r.veredito.resumo
    assert "link disfarçado" in r.veredito.resumo


def test_vale_o_authentication_results_do_servidor_receptor() -> None:
    """O cabeçalho de baixo, forjado com "pass", não pode mascarar a falha real."""
    auth = analisar(_ler("email_phishing.eml")).autenticacao
    assert (auth.spf, auth.dkim, auth.dmarc) == ("fail", "none", "fail")
    assert auth.servidor == "mail.destino.example"


def test_indicadores_extraidos_do_phishing() -> None:
    r = analisar(_ler("email_phishing.eml"))

    assert [s.ip for s in r.caminho] == ["203.0.113.77", "198.51.100.25"]  # cronológico
    assert r.ips == ["203.0.113.77", "198.51.100.25"]
    assert "banco-seguro.example" in r.dominios
    assert all(link.url_desarmada.startswith("hxxp") for link in r.links)
    assert all("[.]" in link.url_desarmada or "203" in link.url_desarmada for link in r.links)
    anexo = r.anexos[0]
    assert anexo.nome == "fatura.pdf.exe"
    assert anexo.sha256 == hashlib.sha256(base64.b64decode("TVqQAAMAAAAEAAAA//8AAA==")).hexdigest()


def test_email_legitimo_nao_tem_sinais() -> None:
    r = analisar(_ler("email_legitimo.eml"))

    assert r.veredito.classificacao == "sem_sinais_fortes"
    assert r.sinais == []
    assert (r.autenticacao.spf, r.autenticacao.dkim, r.autenticacao.dmarc) == (
        "pass",
        "pass",
        "pass",
    )
    assert "seguro" in r.veredito.resumo  # nunca afirma que é seguro sem ressalva
    assert any("reputação" in lim for lim in r.limitacoes)
    # o link aparece no texto e no HTML, mas é listado uma vez, com o texto do HTML
    assert [(link.dominio, link.texto) for link in r.links] == [
        ("loja.example.com", "loja.example.com")
    ]


def _email(remetente: str = "a@loja.example.com", anexo: str | None = None) -> bytes:
    msg = EmailMessage()
    msg["From"] = remetente
    msg["To"] = "b@destino.example"
    msg["Subject"] = "teste"
    msg.set_content("corpo")
    if anexo:
        msg.add_attachment(b"conteudo", maintype="application", subtype="octet-stream",
                           filename=anexo)  # fmt: skip
    return msg.as_bytes()


def test_sem_cabecalhos_de_autenticacao_vira_limitacao() -> None:
    r = analisar(_email())
    assert r.sinais == []
    assert any("SPF, DKIM e DMARC" in lim for lim in r.limitacoes)


@pytest.mark.parametrize(
    ("nome", "esperado"),
    [
        ("relatorio.2026.zip", {"anexo_compactado"}),
        ("fatura.pdf.zip", {"anexo_compactado", "extensao_dupla"}),
        ("boleto.html", {"anexo_perigoso"}),
        ("planilha.xlsm", {"anexo_perigoso"}),
        ("contrato.pdf", set()),
    ],
)
def test_anexos(nome: str, esperado: set[str]) -> None:
    assert _codigos(_email(anexo=nome)) == esperado


@pytest.mark.parametrize("dados", [b"", b"   \n", b"isto nao e um e-mail"])
def test_arquivo_que_nao_e_email_e_recusado(dados: bytes) -> None:
    with pytest.raises(EmailInvalidoError):
        analisar(dados)


@pytest.mark.parametrize(
    ("dominio", "base"),
    [
        ("mail.banco.example.com.br", "example.com.br"),
        ("www.loja.example.com", "example.com"),
        ("example.org", "example.org"),
    ],
)
def test_dominio_base(dominio: str, base: str) -> None:
    assert dominio_base(dominio) == base


def test_desarmar() -> None:
    assert desarmar("https://login.example.com/a.b") == "hxxps://login[.]example[.]com/a.b"


@pytest.fixture
def api() -> TestClient:
    return TestClient(create_app())


def test_api_analisa_arquivo_enviado(api: TestClient) -> None:
    resposta = api.post(
        "/v1/analise/email",
        files={"arquivo": ("suspeito.eml", _ler("email_phishing.eml"), "message/rfc822")},
    )
    assert resposta.status_code == 200
    assert resposta.json()["veredito"]["classificacao"] == "provavelmente_malicioso"


def test_api_recusa_arquivo_invalido(api: TestClient) -> None:
    resposta = api.post("/v1/analise/email", files={"arquivo": ("x.eml", b"ola", "text/plain")})
    assert resposta.status_code == 422


def test_api_recusa_arquivo_grande(api: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_v1, "LIMITE_BYTES", 100)
    resposta = api.post(
        "/v1/analise/email", files={"arquivo": ("x.eml", _ler("email_legitimo.eml"), "text/plain")}
    )
    assert resposta.status_code == 413

"""Alertas Mayday/Pan-Pan por e-mail (ADR 0012)."""

import copy
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from panpanzero import alertas
from panpanzero.coleta import executar
from panpanzero.fontes.cisa_kev import CisaKev
from panpanzero.modelos import AlertaEnviado, AssinaturaAlerta, AvaliacaoSsvc, Usuario
from tests.conftest import servindo_json
from tests.test_contas import DONO, MEMBRO, SENHA, _auth, _convite, _dono_com_2fa
from tests.test_email import ServidorFalso, _corpo, _para
from tests.test_email import _smtp as _smtp
from tests.test_email import api as api

AGORA = datetime(2026, 12, 19, 12, tzinfo=UTC)


@pytest.fixture
def catalogo(fabrica: sessionmaker[Session], catalogo_kev: dict[str, Any]) -> None:
    """Cisco (ransomware) e Mitel entram em 18/12; Linux é antigo."""
    dados = copy.deepcopy(catalogo_kev)
    for v in dados["vulnerabilities"]:
        if v["cveID"] == "CVE-2026-20316":
            v["dateAdded"] = "2026-12-18"
    with servindo_json(dados) as cliente:
        executar(fabrica, CisaKev(), cliente)
    with fabrica() as sessao:
        sessao.add(
            AvaliacaoSsvc(
                cve_id="CVE-2026-146888",
                situacao="avaliada",
                exploracao="active",
                automatizavel=True,
                impacto_tecnico="total",
                verificada_em=AGORA,
            )
        )
        sessao.commit()


def _membro(api: TestClient, fabrica: sessionmaker[Session]) -> str:
    convite = _convite(fabrica, MEMBRO)
    resposta = api.post(f"/v1/conta/convites/{convite}", json={"nome": "Membro", "senha": SENHA})
    return str(resposta.json()["token"])


def _alertas(fabrica: sessionmaker[Session]) -> list[Any]:
    ServidorFalso.enviadas.clear()
    alertas.processar(fabrica, AGORA)
    return [m for m in ServidorFalso.enviadas if "catálogo da CISA" in str(m["Subject"])]


def test_inscricao_pela_conta(api: TestClient, fabrica: sessionmaker[Session]) -> None:
    token = _membro(api, fabrica)
    inicial = api.get("/v1/conta/alertas", headers=_auth(token)).json()
    assert inicial == {"niveis": None, "email_configurado": True}
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    assert api.get("/v1/conta/alertas", headers=_auth(token)).json()["niveis"] == "mayday"
    exportado = api.get("/v1/conta/exportar", headers=_auth(token)).json()
    assert exportado["alertas_por_email"]["niveis"] == "mayday"
    api.put("/v1/conta/alertas", json={"niveis": None}, headers=_auth(token))
    assert api.get("/v1/conta/alertas", headers=_auth(token)).json()["niveis"] is None


def test_anonimo_nao_se_inscreve(api: TestClient) -> None:
    assert api.put("/v1/conta/alertas", json={"niveis": "mayday"}).status_code == 401


def test_so_mayday_recebe_so_ransomware(
    api: TestClient,
    fabrica: sessionmaker[Session],
    catalogo: None,
) -> None:
    token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    [mensagem] = _alertas(fabrica)
    assert mensagem["To"] == MEMBRO
    assert mensagem["Subject"] == "Pan-Pan Zero: 1 Mayday no catálogo da CISA"
    corpo = _corpo(mensagem)
    assert "[MAYDAY · usada por ransomware] CVE-2026-20316" in corpo
    assert "CVE-2026-146888" not in corpo
    assert "CVE-2026-53362" not in corpo  # fora da janela de 7 dias


def test_mayday_e_panpan_usa_o_ssvc_do_perfil(
    api: TestClient,
    fabrica: sessionmaker[Session],
    catalogo: None,
) -> None:
    token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday_panpan"}, headers=_auth(token))
    [mensagem] = _alertas(fabrica)
    assert mensagem["Subject"] == "Pan-Pan Zero: 1 Mayday e 1 Pan-Pan no catálogo da CISA"
    corpo = _corpo(mensagem)
    assert corpo.index("CVE-2026-20316") < corpo.index("CVE-2026-146888")  # Mayday primeiro
    assert "[PAN-PAN · SSVC Act] CVE-2026-146888" in corpo


def test_cada_cve_e_avisada_uma_vez(
    api: TestClient,
    fabrica: sessionmaker[Session],
    catalogo: None,
) -> None:
    token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    assert len(_alertas(fabrica)) == 1
    assert _alertas(fabrica) == []


def test_falha_no_envio_tenta_de_novo(
    api: TestClient,
    fabrica: sessionmaker[Session],
    catalogo: None,
) -> None:
    token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    ServidorFalso.falhar = True
    assert _alertas(fabrica) == []
    with fabrica() as sessao:
        assert sessao.scalars(select(AlertaEnviado)).all() == []
    ServidorFalso.falhar = False
    assert len(_alertas(fabrica)) == 1


def test_sem_inscricao_nao_recebe(
    api: TestClient,
    fabrica: sessionmaker[Session],
    catalogo: None,
) -> None:
    _dono_com_2fa(api, fabrica)
    _membro(api, fabrica)
    assert _alertas(fabrica) == []


def _token_do_email(mensagem: Any) -> str:
    cabecalho = str(mensagem["List-Unsubscribe"])
    return cabecalho.rsplit("/", 1)[-1].rstrip(">")


def test_descadastro_em_um_clique(
    api: TestClient,
    fabrica: sessionmaker[Session],
    catalogo: None,
) -> None:
    token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    [mensagem] = _alertas(fabrica)
    assert mensagem["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    assert str(mensagem["List-Unsubscribe"]).startswith(
        "<https://panpanzero.test/v1/alertas/descadastro/"
    )
    descadastro = _token_do_email(mensagem)
    assert f"https://panpanzero.test/alertas/sair/{descadastro}" in _corpo(mensagem)

    # Abrir o link (ou um antivírus que segue links) não descadastra.
    pagina = api.get(f"/v1/alertas/descadastro/{descadastro}", follow_redirects=False)
    assert pagina.status_code == 303
    assert pagina.headers["location"] == f"https://panpanzero.test/alertas/sair/{descadastro}"
    assert api.get("/v1/conta/alertas", headers=_auth(token)).json()["niveis"] == "mayday"

    # O POST do provedor, sem login, como na RFC 8058.
    resposta = api.post(
        f"/v1/alertas/descadastro/{descadastro}",
        content="List-Unsubscribe=One-Click",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert resposta.status_code == 200
    assert api.get("/v1/conta/alertas", headers=_auth(token)).json()["niveis"] is None


def test_link_antigo_nao_vale_depois_de_nova_inscricao(
    api: TestClient,
    fabrica: sessionmaker[Session],
    catalogo: None,
) -> None:
    token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    antigo = _token_do_email(_alertas(fabrica)[0])
    api.post(f"/v1/alertas/descadastro/{antigo}")
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    api.post(f"/v1/alertas/descadastro/{antigo}")
    assert api.get("/v1/conta/alertas", headers=_auth(token)).json()["niveis"] == "mayday"


@pytest.mark.parametrize("token", ["", "abc", "1.", "1.xxxx", "999.abc", "x.y.z"])
def test_token_invalido_nao_descadastra_ninguem(
    api: TestClient,
    fabrica: sessionmaker[Session],
    token: str,
) -> None:
    sessao_token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(sessao_token))
    if token:
        assert api.post(f"/v1/alertas/descadastro/{token}").status_code == 200
    assert api.get("/v1/conta/alertas", headers=_auth(sessao_token)).json()["niveis"] == "mayday"


def test_excluir_conta_apaga_a_inscricao(
    api: TestClient,
    fabrica: sessionmaker[Session],
) -> None:
    _dono_com_2fa(api, fabrica)
    token = _membro(api, fabrica)
    api.put("/v1/conta/alertas", json={"niveis": "mayday"}, headers=_auth(token))
    api.post("/v1/conta/excluir", json={"senha": SENHA}, headers=_auth(token))
    with fabrica() as sessao:
        assert sessao.scalars(select(AssinaturaAlerta)).all() == []
        assert sessao.scalars(select(Usuario).where(Usuario.email == MEMBRO)).first() is None
    assert DONO  # o dono continua


def test_sem_smtp_nao_processa(
    fabrica: sessionmaker[Session], catalogo: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from panpanzero.config import get_settings

    monkeypatch.setenv("PANPAN_SMTP_HOST", "")
    get_settings.cache_clear()
    assert alertas.processar(fabrica, AGORA) == 0
    assert _para(MEMBRO) == []

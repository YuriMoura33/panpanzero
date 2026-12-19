from datetime import date, timedelta

import pytest
from alembic import command

from panpanzero.fontes import FONTES, Manifesto
from tests.conftest import config_alembic


def _manifesto(**mudancas: object) -> Manifesto:
    base: dict[str, object] = {
        "id": "exemplo",
        "nome": "Exemplo",
        "descricao": "",
        "url": "https://exemplo.org",
        "termos_url": "https://exemplo.org/termos",
        "licenca": "CC0 1.0",
        "licenca_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "atribuicao": "Fonte: Exemplo",
        "redistribuivel": True,
        "admiralty": "B2",
        "intervalo_coleta": timedelta(hours=1),
        "verificado_em": date(2026, 12, 19),
    }
    base.update(mudancas)
    return Manifesto(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "mudanca",
    [
        {"admiralty": "G1"},
        {"admiralty": "A7"},
        {"id": "Com Espaço"},
        {"intervalo_coleta": timedelta(0)},
    ],
)
def test_manifesto_invalido_e_recusado(mudanca: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        _manifesto(**mudanca)


def test_todas_as_fontes_declaram_termos_e_licenca() -> None:
    for fonte_id, fonte in FONTES.items():
        m = fonte.manifesto
        assert m.id == fonte_id
        assert m.termos_url.startswith("https://")
        assert m.licenca_url.startswith("https://")
        assert m.atribuicao


def test_migracoes_batem_com_os_modelos(url_banco: str) -> None:
    """Falha se alguém mudar modelos.py sem criar a migração correspondente."""
    command.check(config_alembic(url_banco))

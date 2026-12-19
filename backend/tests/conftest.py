"""Fixtures compartilhadas.

Por padrão os testes usam um SQLite temporário. Para rodar contra PostgreSQL
(como na CI), defina PANPAN_TEST_DATABASE_URL.
"""

import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from panpanzero.db import url_sqlalchemy

RAIZ = Path(__file__).resolve().parents[1]
AMOSTRAS = Path(__file__).parent / "amostras"


def config_alembic(url: str) -> Config:
    cfg = Config(str(RAIZ / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


@pytest.fixture
def url_banco(tmp_path: Path) -> Iterator[str]:
    url = url_sqlalchemy(
        os.environ.get("PANPAN_TEST_DATABASE_URL") or f"sqlite:///{(tmp_path / 't.db').as_posix()}"
    )
    cfg = config_alembic(url)
    command.upgrade(cfg, "head")
    yield url
    command.downgrade(cfg, "base")


@pytest.fixture
def fabrica(url_banco: str) -> Iterator[sessionmaker[Session]]:
    engine = create_engine(url_banco)
    yield sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def catalogo_kev() -> dict[str, Any]:
    """Três entradas reais do CISA KEV (CC0), com ransomware e triagem forense."""
    return json.loads((AMOSTRAS / "kev.json").read_text(encoding="utf-8"))


def cliente_falso(resposta: Callable[[httpx2.Request], httpx2.Response]) -> httpx2.Client:
    """Cliente HTTP que nunca sai para a internet."""
    return httpx2.Client(transport=httpx2.MockTransport(resposta))


def servindo_json(dados: Any) -> httpx2.Client:
    return cliente_falso(lambda _req: httpx2.Response(200, json=dados))

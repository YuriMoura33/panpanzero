"""Conexão com o banco de dados (PostgreSQL em produção, SQLite no desenvolvimento)."""

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from panpanzero.config import get_settings


def url_sqlalchemy(url: str) -> str:
    """Converte uma URL PostgreSQL comum para o driver psycopg 3."""
    for prefixo in ("postgresql://", "postgres://"):
        if url.startswith(prefixo):
            return "postgresql+psycopg://" + url.removeprefix(prefixo)
    return url


@lru_cache
def obter_engine() -> Engine:
    return create_engine(url_sqlalchemy(get_settings().database_url), pool_pre_ping=True)


@lru_cache
def fabrica_sessoes() -> sessionmaker[Session]:
    return sessionmaker(obter_engine(), expire_on_commit=False)


def obter_sessao() -> Iterator[Session]:
    """Dependência do FastAPI: uma sessão por requisição."""
    with fabrica_sessoes()() as sessao:
        yield sessao

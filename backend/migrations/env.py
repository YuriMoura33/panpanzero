"""Ambiente do Alembic: usa a mesma configuração e os mesmos modelos da aplicação."""

from alembic import context
from sqlalchemy import Connection, create_engine, pool

from panpanzero.config import get_settings
from panpanzero.db import url_sqlalchemy
from panpanzero.modelos import Base

config = context.config
URL = config.get_main_option("sqlalchemy.url") or url_sqlalchemy(get_settings().database_url)


def _rodar(conexao: Connection) -> None:
    context.configure(
        connection=conexao,
        target_metadata=Base.metadata,
        render_as_batch=True,  # permite ALTER TABLE no SQLite
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    context.configure(url=URL, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_engine(URL, poolclass=pool.NullPool)
    with engine.connect() as conexao:
        _rodar(conexao)
    engine.dispose()

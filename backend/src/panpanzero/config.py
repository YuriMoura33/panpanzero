"""Configuração lida de variáveis de ambiente (prefixo PANPAN_).

Nunca coloque segredos no código.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

from panpanzero import __version__


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PANPAN_", env_file=".env", extra="ignore")

    environment: str = "development"
    cors_origins: list[str] = ["http://localhost:3000", "http://localhost:5173"]
    # Sem variável definida, usa um SQLite local, útil para desenvolver sem Docker.
    # Em produção, aponte para o PostgreSQL (o Compose já faz isso).
    database_url: str = "sqlite:///./panpanzero-dev.db"
    # Identificação enviada às fontes de dados nas coletas.
    user_agent: str = f"PanPanZero/{__version__}"
    http_timeout_segundos: float = 60.0


@lru_cache
def get_settings() -> Settings:
    return Settings()

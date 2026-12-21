"""Aplicação FastAPI do Pan-Pan Zero."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from panpanzero import __version__, api_alertas, api_contas, api_v1
from panpanzero.config import get_settings


class Health(BaseModel):
    status: str
    version: str
    environment: str


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Pan-Pan Zero API",
        version=__version__,
        description="Inteligência de ameaças aberta para apoio à decisão. Aja antes do Mayday.",
        license_info={"name": "AGPL-3.0-only", "identifier": "AGPL-3.0-only"},
    )
    if settings.environment == "production" and settings.chave_secreta is None:
        # Sem ela, o 2FA não funciona: melhor não subir do que falhar no primeiro login.
        raise RuntimeError("defina PANPAN_CHAVE_SECRETA antes de subir em produção")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET"],
        allow_headers=["*"],
    )

    @app.get("/health", response_model=Health, tags=["operação"])
    def health() -> Health:
        """Indica que a API está no ar. Usado pelo Docker e pelo monitoramento."""
        return Health(status="ok", version=__version__, environment=settings.environment)

    app.include_router(api_v1.router)
    app.include_router(api_contas.router)
    app.include_router(api_alertas.conta)
    app.include_router(api_alertas.publico)
    return app


app = create_app()

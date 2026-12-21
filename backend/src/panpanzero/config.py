"""Configuração lida de variáveis de ambiente (prefixo PANPAN_).

Nunca coloque segredos no código.
"""

from functools import lru_cache

from pydantic import SecretStr, field_validator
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
    # Chave Fernet que cifra os segredos de 2FA. Obrigatória em produção. Gere com:
    # python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    chave_secreta: SecretStr | None = None
    # Endereço público do site. O retorno do Google e do GitHub vai para
    # <site_url>/entrar/oauth/<provedor>/retorno, que precisa estar cadastrado no app OAuth.
    site_url: str = "http://localhost:5173"
    # Login com Google e GitHub (ADR 0009): cada provedor só aparece com as duas variáveis.
    google_client_id: str | None = None
    google_client_secret: SecretStr | None = None
    github_client_id: str | None = None
    github_client_secret: SecretStr | None = None
    # Só para desenvolvimento e testes: troca os endereços dos provedores por um
    # simulador local. Ignorado quando environment=production.
    oauth_simulado_url: str | None = None
    # Modo pessoal (ADR 0010): chaves do dono da instalação para fontes de uso só pessoal.
    # Sem a variável, a fonte simplesmente não é consultada.
    virustotal_chave: SecretStr | None = None
    abuseipdb_chave: SecretStr | None = None

    # E-mail por SMTP (ADR 0011), por exemplo o Amazon SES em São Paulo:
    # host email-smtp.sa-east-1.amazonaws.com, porta 587 (STARTTLS) ou 465 (TLS direto).
    # Sem host, usuário e senha, nada é enviado e o dono copia os links, como antes.
    smtp_host: str | None = None
    smtp_porta: int = 587
    smtp_usuario: str | None = None
    smtp_senha: SecretStr | None = None
    email_remetente: str = "Pan-Pan Zero <no-reply@panpanzero.com.br>"
    # Contato mostrado no rodapé dos e-mails (opcional).
    email_contato: str | None = None

    @field_validator(
        "virustotal_chave",
        "abuseipdb_chave",
        "smtp_host",
        "smtp_usuario",
        "smtp_senha",
        "email_contato",
        mode="before",
    )
    @classmethod
    def _vazia_e_ausente(cls, valor: object) -> object:
        # O Compose passa a variável vazia quando ela não está no .env.
        return None if isinstance(valor, str) and not valor.strip() else valor


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""Tabelas do banco de dados.

Os tipos são genéricos para funcionar no PostgreSQL e no SQLite. Toda mudança
aqui precisa de uma migração em `migrations/versions/` (os testes conferem).
"""

from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Date,
    DateTime,
    Dialect,
    ForeignKey,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator


class DataHoraUTC(TypeDecorator[datetime]):
    """Data e hora sempre em UTC e sempre com fuso, inclusive no SQLite."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("datas e horas precisam ter fuso horário")
        value = value.astimezone(UTC)
        return value.replace(tzinfo=None) if dialect.name == "sqlite" else value

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )


class ExecucaoColeta(Base):
    """Registro de cada coleta: alimenta o painel de proveniência e frescor."""

    __tablename__ = "execucao_coleta"

    id: Mapped[int] = mapped_column(primary_key=True)
    fonte: Mapped[str] = mapped_column(String(64), index=True)
    iniciada_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    concluida_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    status: Mapped[str] = mapped_column(String(16))  # "sucesso" ou "falha"
    versao_fonte: Mapped[str | None] = mapped_column(String(64))
    itens_lidos: Mapped[int] = mapped_column(default=0)
    itens_novos: Mapped[int] = mapped_column(default=0)
    itens_atualizados: Mapped[int] = mapped_column(default=0)
    itens_rejeitados: Mapped[int] = mapped_column(default=0)
    erro: Mapped[str | None] = mapped_column(Text)


class VulnerabilidadeExplorada(Base):
    """Vulnerabilidade com exploração ativa confirmada (catálogo CISA KEV)."""

    __tablename__ = "vulnerabilidade_explorada"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    fornecedor: Mapped[str] = mapped_column(Text)
    produto: Mapped[str] = mapped_column(Text)
    nome: Mapped[str] = mapped_column(Text)
    descricao: Mapped[str] = mapped_column(Text)
    acao_requerida: Mapped[str] = mapped_column(Text)
    data_inclusao: Mapped[date] = mapped_column(Date, index=True)
    prazo: Mapped[date] = mapped_column(Date)
    # True: uso em campanha de ransomware confirmado pela CISA.
    # False: a CISA não tem confirmação (não significa "nunca usado").
    uso_ransomware_conhecido: Mapped[bool | None]
    # Exige triagem forense segundo a BOD 26-04 da CISA.
    triagem_forense: Mapped[bool | None]
    notas: Mapped[str] = mapped_column(Text, default="")
    cwes: Mapped[list[str]] = mapped_column(JSON, default=list)
    # False quando a CISA retira a entrada do catálogo (mantemos o histórico).
    presente_no_catalogo: Mapped[bool] = mapped_column(default=True)
    versao_catalogo: Mapped[str] = mapped_column(String(64))
    primeira_coleta_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    atualizado_em: Mapped[datetime] = mapped_column(DataHoraUTC())


class AvaliacaoSsvc(Base):
    """Pontos SSVC publicados pela CISA no Vulnrichment para uma CVE do KEV."""

    __tablename__ = "avaliacao_ssvc"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # "avaliada": a CISA publicou os pontos; "sem_avaliacao": não há registro ou pontos SSVC.
    situacao: Mapped[str] = mapped_column(String(16))
    exploracao: Mapped[str | None] = mapped_column(String(8))  # none, poc ou active
    automatizavel: Mapped[bool | None]
    impacto_tecnico: Mapped[str | None] = mapped_column(String(8))  # partial ou total
    versao: Mapped[str | None] = mapped_column(String(16))
    avaliada_em: Mapped[datetime | None] = mapped_column(DataHoraUTC())  # data da CISA
    verificada_em: Mapped[datetime] = mapped_column(DataHoraUTC(), index=True)  # nossa consulta


# --------------------------------------------------------------------------- contas
# Coleta mínima (LGPD): e-mail, nome, preferências. Sem IP, sem rastreamento.


class Usuario(Base):
    __tablename__ = "usuario"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)  # sempre minúsculo
    nome: Mapped[str] = mapped_column(String(100))
    papel: Mapped[str] = mapped_column(String(8))  # "dono" ou "membro"
    senha_hash: Mapped[str | None] = mapped_column(Text)
    # Segredo TOTP cifrado com a chave do servidor (PANPAN_CHAVE_SECRETA).
    totp_segredo_cifrado: Mapped[str | None] = mapped_column(Text)
    totp_ativo: Mapped[bool] = mapped_column(default=False)
    # Último passo de 30 s aceito: impede reutilizar o mesmo código.
    totp_ultimo_passo: Mapped[int | None]
    preferencias: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    criado_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    ultimo_acesso_em: Mapped[datetime | None] = mapped_column(DataHoraUTC())


class SessaoUsuario(Base):
    """Sessão de login. Guardamos só o hash do token; o token fica no cookie do navegador."""

    __tablename__ = "sessao_usuario"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    usuario_id: Mapped[int] = mapped_column(
        ForeignKey("usuario.id", ondelete="CASCADE"), index=True
    )
    estado: Mapped[str] = mapped_column(String(16))  # "pendente_2fa" ou "ativa"
    criada_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    expira_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    ultimo_uso_em: Mapped[datetime] = mapped_column(DataHoraUTC())


class Convite(Base):
    """Link de uso único: cadastro por convite ou redefinição de acesso."""

    __tablename__ = "convite"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    tipo: Mapped[str] = mapped_column(String(16))  # "cadastro" ou "redefinicao"
    email: Mapped[str] = mapped_column(String(254), index=True)
    papel: Mapped[str] = mapped_column(String(8))
    criado_por_id: Mapped[int | None] = mapped_column(ForeignKey("usuario.id", ondelete="SET NULL"))
    criado_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    expira_em: Mapped[datetime] = mapped_column(DataHoraUTC())
    usado_em: Mapped[datetime | None] = mapped_column(DataHoraUTC())


class CodigoRecuperacao(Base):
    """Códigos de uso único para entrar se o celular com o autenticador for perdido."""

    __tablename__ = "codigo_recuperacao"

    id: Mapped[int] = mapped_column(primary_key=True)
    usuario_id: Mapped[int] = mapped_column(
        ForeignKey("usuario.id", ondelete="CASCADE"), index=True
    )
    codigo_hash: Mapped[str] = mapped_column(String(64))
    usado_em: Mapped[datetime | None] = mapped_column(DataHoraUTC())


class VinculoOAuth(Base):
    """Conta do Google ou do GitHub ligada a um usuário que já existe (ADR 0009).

    A chave é o identificador estável do provedor (`sub` no Google, `id` no GitHub),
    nunca o e-mail, que pode mudar ou ser reaproveitado.
    """

    __tablename__ = "vinculo_oauth"
    __table_args__ = (UniqueConstraint("provedor", "sujeito"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    usuario_id: Mapped[int] = mapped_column(
        ForeignKey("usuario.id", ondelete="CASCADE"), index=True
    )
    provedor: Mapped[str] = mapped_column(String(16))  # "google" ou "github"
    sujeito: Mapped[str] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(254))  # só para mostrar na tela
    criado_em: Mapped[datetime] = mapped_column(DataHoraUTC())


class EstadoOAuth(Base):
    """Pedido de login em andamento: vale 10 minutos e é usado uma vez só."""

    __tablename__ = "estado_oauth"

    estado_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    provedor: Mapped[str] = mapped_column(String(16))
    finalidade: Mapped[str] = mapped_column(String(16))  # "entrar" ou "vincular"
    usuario_id: Mapped[int | None] = mapped_column(ForeignKey("usuario.id", ondelete="CASCADE"))
    # Verificador PKCE e nonce, cifrados com a chave do servidor.
    verificador_cifrado: Mapped[str] = mapped_column(Text)
    nonce: Mapped[str] = mapped_column(String(64))
    expira_em: Mapped[datetime] = mapped_column(DataHoraUTC(), index=True)


class AssinaturaAlerta(Base):
    """Inscrição de uma conta nos alertas por e-mail (ADR 0012). Sem linha, sem alerta."""

    __tablename__ = "assinatura_alerta"

    usuario_id: Mapped[int] = mapped_column(
        ForeignKey("usuario.id", ondelete="CASCADE"), primary_key=True
    )
    # "mayday" (só falhas já usadas por ransomware) ou "mayday_panpan" (também SSVC Act).
    niveis: Mapped[str] = mapped_column(String(16))
    # Muda a cada nova inscrição: invalida os links de descadastro de e-mails antigos.
    criada_em: Mapped[datetime] = mapped_column(DataHoraUTC())


class AlertaEnviado(Base):
    """CVE já avisada a uma conta, para não repetir o alerta. Apagada após 30 dias."""

    __tablename__ = "alerta_enviado"

    usuario_id: Mapped[int] = mapped_column(
        ForeignKey("usuario.id", ondelete="CASCADE"), primary_key=True
    )
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enviado_em: Mapped[datetime] = mapped_column(DataHoraUTC(), index=True)

"""Contas: usuários, sessões, convites e códigos de recuperação.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-21
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DATA = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "usuario",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("nome", sa.String(length=100), nullable=False),
        sa.Column("papel", sa.String(length=8), nullable=False),
        sa.Column("senha_hash", sa.Text(), nullable=True),
        sa.Column("totp_segredo_cifrado", sa.Text(), nullable=True),
        sa.Column("totp_ativo", sa.Boolean(), nullable=False),
        sa.Column("totp_ultimo_passo", sa.Integer(), nullable=True),
        sa.Column("preferencias", sa.JSON(), nullable=False),
        sa.Column("criado_em", DATA, nullable=False),
        sa.Column("ultimo_acesso_em", DATA, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_usuario")),
        sa.UniqueConstraint("email", name=op.f("uq_usuario_email")),
    )
    op.create_table(
        "sessao_usuario",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("usuario_id", sa.Integer(), nullable=False),
        sa.Column("estado", sa.String(length=16), nullable=False),
        sa.Column("criada_em", DATA, nullable=False),
        sa.Column("expira_em", DATA, nullable=False),
        sa.Column("ultimo_uso_em", DATA, nullable=False),
        sa.ForeignKeyConstraint(
            ["usuario_id"],
            ["usuario.id"],
            name=op.f("fk_sessao_usuario_usuario_id_usuario"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("token_hash", name=op.f("pk_sessao_usuario")),
    )
    op.create_index(op.f("ix_sessao_usuario_usuario_id"), "sessao_usuario", ["usuario_id"])
    op.create_table(
        "convite",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("tipo", sa.String(length=16), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("papel", sa.String(length=8), nullable=False),
        sa.Column("criado_por_id", sa.Integer(), nullable=True),
        sa.Column("criado_em", DATA, nullable=False),
        sa.Column("expira_em", DATA, nullable=False),
        sa.Column("usado_em", DATA, nullable=True),
        sa.ForeignKeyConstraint(
            ["criado_por_id"],
            ["usuario.id"],
            name=op.f("fk_convite_criado_por_id_usuario"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("token_hash", name=op.f("pk_convite")),
    )
    op.create_index(op.f("ix_convite_email"), "convite", ["email"])
    op.create_table(
        "codigo_recuperacao",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("usuario_id", sa.Integer(), nullable=False),
        sa.Column("codigo_hash", sa.String(length=64), nullable=False),
        sa.Column("usado_em", DATA, nullable=True),
        sa.ForeignKeyConstraint(
            ["usuario_id"],
            ["usuario.id"],
            name=op.f("fk_codigo_recuperacao_usuario_id_usuario"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_codigo_recuperacao")),
    )
    op.create_index(op.f("ix_codigo_recuperacao_usuario_id"), "codigo_recuperacao", ["usuario_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_codigo_recuperacao_usuario_id"), table_name="codigo_recuperacao")
    op.drop_table("codigo_recuperacao")
    op.drop_index(op.f("ix_convite_email"), table_name="convite")
    op.drop_table("convite")
    op.drop_index(op.f("ix_sessao_usuario_usuario_id"), table_name="sessao_usuario")
    op.drop_table("sessao_usuario")
    op.drop_table("usuario")

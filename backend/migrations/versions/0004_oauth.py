"""Login com Google e GitHub: vínculos de conta e pedidos em andamento.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-21
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DATA = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "vinculo_oauth",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("usuario_id", sa.Integer(), nullable=False),
        sa.Column("provedor", sa.String(length=16), nullable=False),
        sa.Column("sujeito", sa.String(length=255), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=True),
        sa.Column("criado_em", DATA, nullable=False),
        sa.ForeignKeyConstraint(
            ["usuario_id"],
            ["usuario.id"],
            name=op.f("fk_vinculo_oauth_usuario_id_usuario"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vinculo_oauth")),
        sa.UniqueConstraint("provedor", "sujeito", name=op.f("uq_vinculo_oauth_provedor")),
    )
    op.create_index(
        op.f("ix_vinculo_oauth_usuario_id"), "vinculo_oauth", ["usuario_id"], unique=False
    )
    op.create_table(
        "estado_oauth",
        sa.Column("estado_hash", sa.String(length=64), nullable=False),
        sa.Column("provedor", sa.String(length=16), nullable=False),
        sa.Column("finalidade", sa.String(length=16), nullable=False),
        sa.Column("usuario_id", sa.Integer(), nullable=True),
        sa.Column("verificador_cifrado", sa.Text(), nullable=False),
        sa.Column("nonce", sa.String(length=64), nullable=False),
        sa.Column("expira_em", DATA, nullable=False),
        sa.ForeignKeyConstraint(
            ["usuario_id"],
            ["usuario.id"],
            name=op.f("fk_estado_oauth_usuario_id_usuario"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("estado_hash", name=op.f("pk_estado_oauth")),
    )
    op.create_index(op.f("ix_estado_oauth_expira_em"), "estado_oauth", ["expira_em"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_estado_oauth_expira_em"), table_name="estado_oauth")
    op.drop_table("estado_oauth")
    op.drop_index(op.f("ix_vinculo_oauth_usuario_id"), table_name="vinculo_oauth")
    op.drop_table("vinculo_oauth")

"""Alertas Mayday/Pan-Pan por e-mail: inscrições e alertas já enviados.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-21
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DATA = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "assinatura_alerta",
        sa.Column("usuario_id", sa.Integer(), nullable=False),
        sa.Column("niveis", sa.String(length=16), nullable=False),
        sa.Column("criada_em", DATA, nullable=False),
        sa.ForeignKeyConstraint(
            ["usuario_id"],
            ["usuario.id"],
            name=op.f("fk_assinatura_alerta_usuario_id_usuario"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("usuario_id", name=op.f("pk_assinatura_alerta")),
    )
    op.create_table(
        "alerta_enviado",
        sa.Column("usuario_id", sa.Integer(), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("enviado_em", DATA, nullable=False),
        sa.ForeignKeyConstraint(
            ["usuario_id"],
            ["usuario.id"],
            name=op.f("fk_alerta_enviado_usuario_id_usuario"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("usuario_id", "cve_id", name=op.f("pk_alerta_enviado")),
    )
    op.create_index(
        op.f("ix_alerta_enviado_enviado_em"), "alerta_enviado", ["enviado_em"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_alerta_enviado_enviado_em"), table_name="alerta_enviado")
    op.drop_table("alerta_enviado")
    op.drop_table("assinatura_alerta")

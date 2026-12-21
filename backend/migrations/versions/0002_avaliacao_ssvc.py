"""Avaliações SSVC da CISA (Vulnrichment) para as CVEs do KEV.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-21
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "avaliacao_ssvc",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("situacao", sa.String(length=16), nullable=False),
        sa.Column("exploracao", sa.String(length=8), nullable=True),
        sa.Column("automatizavel", sa.Boolean(), nullable=True),
        sa.Column("impacto_tecnico", sa.String(length=8), nullable=True),
        sa.Column("versao", sa.String(length=16), nullable=True),
        sa.Column("avaliada_em", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verificada_em", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_avaliacao_ssvc")),
    )
    op.create_index(op.f("ix_avaliacao_ssvc_verificada_em"), "avaliacao_ssvc", ["verificada_em"])


def downgrade() -> None:
    op.drop_index(op.f("ix_avaliacao_ssvc_verificada_em"), table_name="avaliacao_ssvc")
    op.drop_table("avaliacao_ssvc")

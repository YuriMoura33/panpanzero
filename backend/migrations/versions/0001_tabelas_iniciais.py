"""Tabelas iniciais: execuções de coleta e vulnerabilidades exploradas (CISA KEV).

Revision ID: 0001
Revises:
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "execucao_coleta",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("fonte", sa.String(length=64), nullable=False),
        sa.Column("iniciada_em", sa.DateTime(timezone=True), nullable=False),
        sa.Column("concluida_em", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("versao_fonte", sa.String(length=64), nullable=True),
        sa.Column("itens_lidos", sa.Integer(), nullable=False),
        sa.Column("itens_novos", sa.Integer(), nullable=False),
        sa.Column("itens_atualizados", sa.Integer(), nullable=False),
        sa.Column("itens_rejeitados", sa.Integer(), nullable=False),
        sa.Column("erro", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_execucao_coleta")),
    )
    op.create_index(op.f("ix_execucao_coleta_fonte"), "execucao_coleta", ["fonte"])

    op.create_table(
        "vulnerabilidade_explorada",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("fornecedor", sa.Text(), nullable=False),
        sa.Column("produto", sa.Text(), nullable=False),
        sa.Column("nome", sa.Text(), nullable=False),
        sa.Column("descricao", sa.Text(), nullable=False),
        sa.Column("acao_requerida", sa.Text(), nullable=False),
        sa.Column("data_inclusao", sa.Date(), nullable=False),
        sa.Column("prazo", sa.Date(), nullable=False),
        sa.Column("uso_ransomware_conhecido", sa.Boolean(), nullable=True),
        sa.Column("triagem_forense", sa.Boolean(), nullable=True),
        sa.Column("notas", sa.Text(), nullable=False),
        sa.Column("cwes", sa.JSON(), nullable=False),
        sa.Column("presente_no_catalogo", sa.Boolean(), nullable=False),
        sa.Column("versao_catalogo", sa.String(length=64), nullable=False),
        sa.Column("primeira_coleta_em", sa.DateTime(timezone=True), nullable=False),
        sa.Column("atualizado_em", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_vulnerabilidade_explorada")),
    )
    op.create_index(
        op.f("ix_vulnerabilidade_explorada_data_inclusao"),
        "vulnerabilidade_explorada",
        ["data_inclusao"],
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_vulnerabilidade_explorada_data_inclusao"), table_name="vulnerabilidade_explorada"
    )
    op.drop_table("vulnerabilidade_explorada")
    op.drop_index(op.f("ix_execucao_coleta_fonte"), table_name="execucao_coleta")
    op.drop_table("execucao_coleta")

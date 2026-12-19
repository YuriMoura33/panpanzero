"""Contrato que toda fonte de dados segue (veja docs/adr/0004-politica-de-fontes.md)."""

import re
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Protocol

import httpx2
from sqlalchemy.orm import Session

_ADMIRALTY = re.compile(r"^[A-F][1-6]$")


@dataclass(frozen=True)
class Manifesto:
    """Ficha da fonte. Cada campo precisa estar sustentado no catálogo de fontes."""

    id: str
    nome: str
    descricao: str
    url: str
    termos_url: str
    licenca: str
    licenca_url: str
    atribuicao: str
    # Pode ser reexportada em massa pela nossa API ou em STIX?
    redistribuivel: bool
    # Avaliação do projeto: confiabilidade da fonte (A-F) e da informação (1-6).
    admiralty: str
    intervalo_coleta: timedelta
    verificado_em: date

    def __post_init__(self) -> None:
        if not _ADMIRALTY.match(self.admiralty):
            raise ValueError(f"classificação Admiralty inválida: {self.admiralty!r}")
        if not re.fullmatch(r"[a-z0-9-]+", self.id):
            raise ValueError(f"id de fonte inválido: {self.id!r}")
        if self.intervalo_coleta <= timedelta(0):
            raise ValueError("o intervalo de coleta precisa ser positivo")


@dataclass(frozen=True)
class ResultadoColeta:
    versao_fonte: str | None
    itens_lidos: int
    itens_novos: int
    itens_atualizados: int
    itens_rejeitados: int


class Fonte(Protocol):
    manifesto: Manifesto

    def coletar(self, sessao: Session, cliente: httpx2.Client) -> ResultadoColeta:
        """Baixa, valida e grava os dados na sessão, sem fazer commit."""
        ...

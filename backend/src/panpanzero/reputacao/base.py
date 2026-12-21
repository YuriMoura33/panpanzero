"""Contrato dos plugins de reputação. Veja docs/adr/0006-plugins-de-reputacao.md."""

from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Literal, Protocol

import httpx2
from pydantic import BaseModel

from panpanzero.indicadores import Indicador, TipoIndicador

Avaliacao = Literal["malicioso", "suspeito", "exposicao", "sem_sinais", "sem_registro", "erro"]


@dataclass(frozen=True)
class ManifestoReputacao:
    id: str
    nome: str
    descricao: str
    url: str
    termos_url: str
    tipos: frozenset[TipoIndicador]
    # Os termos permitem mostrar o resultado a qualquer visitante do site?
    # Fontes só pessoais ficam para o modo pessoal, com login e a chave do dono.
    uso_publico: bool
    requer_chave: bool
    verificado_em: date


class Detalhe(BaseModel):
    """Par rótulo e valor mostrado na tela, já em linguagem simples."""

    rotulo: str
    valor: str


class ResultadoFonte(BaseModel):
    fonte_id: str
    fonte_nome: str
    avaliacao: Avaliacao
    resumo: str
    sinais: list[str] = []
    dados: dict[str, Any] = {}
    detalhes: list[Detalhe] = []
    link: str | None = None
    consultado_em: datetime


class PluginReputacao(Protocol):
    manifesto: ManifestoReputacao

    def configurado(self) -> bool:
        """A instalação tem o que a fonte precisa (por exemplo, a chave de API)?"""
        ...

    def consultar(self, indicador: Indicador, cliente: httpx2.Client) -> ResultadoFonte:
        """Consulta a fonte. Falha de rede não levanta exceção: devolve avaliacao="erro"."""
        ...

"""Coletor do catálogo CISA KEV (Known Exploited Vulnerabilities).

Termos verificados em 19/12/2026: licença CC0 1.0, sem exigência de atribuição.
Não usar o logo da CISA nem sugerir endosso. Detalhes em docs/fontes/README.md.
"""

import logging
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any

import httpx2
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from panpanzero.fontes.base import Manifesto, ResultadoColeta
from panpanzero.modelos import VulnerabilidadeExplorada

logger = logging.getLogger(__name__)

URL_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

MANIFESTO = Manifesto(
    id="cisa-kev",
    nome="CISA KEV",
    descricao="Catálogo de vulnerabilidades com exploração ativa confirmada pela CISA (EUA).",
    url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    termos_url="https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
    licenca="CC0 1.0",
    licenca_url="https://creativecommons.org/publicdomain/zero/1.0/",
    atribuicao="Fonte: CISA Known Exploited Vulnerabilities Catalog",
    redistribuivel=True,
    admiralty="A1",
    intervalo_coleta=timedelta(hours=6),
    verificado_em=date(2026, 12, 19),
)

_SIM_NAO = {"Yes": True, "No": False}
_RANSOMWARE = {"Known": True, "Unknown": False}

Cwe = Annotated[str, StringConstraints(pattern=r"^CWE-[0-9]+$")]


class RegistroKev(BaseModel):
    """Uma entrada do catálogo, validada contra o schema oficial da CISA."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    cve_id: str = Field(alias="cveID", pattern=r"^CVE-[0-9]{4}-[0-9]{4,19}$")
    fornecedor: str = Field(alias="vendorProject")
    produto: str = Field(alias="product")
    nome: str = Field(alias="vulnerabilityName")
    data_inclusao: date = Field(alias="dateAdded")
    descricao: str = Field(alias="shortDescription")
    acao_requerida: str = Field(alias="requiredAction")
    prazo: date = Field(alias="dueDate")
    uso_ransomware_conhecido: bool | None = Field(None, alias="knownRansomwareCampaignUse")
    triagem_forense: bool | None = Field(None, alias="forensicTriage")
    notas: str = Field("", alias="notes")
    cwes: list[Cwe] = Field(default_factory=list, alias="cwes")

    @field_validator("uso_ransomware_conhecido", mode="before")
    @classmethod
    def _ransomware(cls, valor: Any) -> bool | None:
        return _converter(valor, _RANSOMWARE, "knownRansomwareCampaignUse")

    @field_validator("triagem_forense", mode="before")
    @classmethod
    def _triagem(cls, valor: Any) -> bool | None:
        return _converter(valor, _SIM_NAO, "forensicTriage")


def _converter(valor: Any, tabela: dict[str, bool], campo: str) -> bool | None:
    if valor is None or valor == "":
        return None
    if valor not in tabela:
        raise ValueError(f"valor inesperado em {campo}: {valor!r}")
    return tabela[valor]


class CatalogoKev(BaseModel):
    versao: str = Field(alias="catalogVersion")
    publicado_em: datetime = Field(alias="dateReleased")
    total: int = Field(alias="count")
    vulnerabilidades: list[dict[str, Any]] = Field(alias="vulnerabilities")


def interpretar(dados: Any) -> tuple[CatalogoKev, list[RegistroKev], int]:
    """Valida o catálogo. Entradas inválidas são descartadas e contadas, sem derrubar a coleta."""
    catalogo = CatalogoKev.model_validate(dados)
    registros: list[RegistroKev] = []
    rejeitados = 0
    for bruto in catalogo.vulnerabilidades:
        try:
            registros.append(RegistroKev.model_validate(bruto))
        except ValidationError as erro:
            rejeitados += 1
            cve = bruto.get("cveID", "?") if isinstance(bruto, dict) else "?"
            logger.warning("entrada do KEV rejeitada (%s): %s", cve, erro.errors()[0]["msg"])
    return catalogo, registros, rejeitados


_CAMPOS = (
    "fornecedor",
    "produto",
    "nome",
    "descricao",
    "acao_requerida",
    "data_inclusao",
    "prazo",
    "uso_ransomware_conhecido",
    "triagem_forense",
    "notas",
    "cwes",
)


def gravar(
    sessao: Session,
    catalogo: CatalogoKev,
    registros: list[RegistroKev],
    rejeitados: int,
    agora: datetime,
) -> tuple[int, int]:
    """Insere ou atualiza as entradas. Devolve (novos, atualizados)."""
    existentes = {v.cve_id: v for v in sessao.scalars(select(VulnerabilidadeExplorada))}
    novos = atualizados = 0
    vistos: set[str] = set()
    for registro in registros:
        vistos.add(registro.cve_id)
        valores = {campo: getattr(registro, campo) for campo in _CAMPOS}
        atual = existentes.get(registro.cve_id)
        if atual is None:
            sessao.add(
                VulnerabilidadeExplorada(
                    cve_id=registro.cve_id,
                    **valores,
                    presente_no_catalogo=True,
                    versao_catalogo=catalogo.versao,
                    primeira_coleta_em=agora,
                    atualizado_em=agora,
                )
            )
            novos += 1
            continue
        mudou = not atual.presente_no_catalogo or any(
            getattr(atual, campo) != valor for campo, valor in valores.items()
        )
        if mudou:
            for campo, valor in valores.items():
                setattr(atual, campo, valor)
            atual.presente_no_catalogo = True
            atual.versao_catalogo = catalogo.versao
            atual.atualizado_em = agora
            atualizados += 1

    # Só marca entradas como retiradas se o catálogo veio completo e íntegro.
    completo = rejeitados == 0 and catalogo.total == len(registros) > 0
    if completo:
        for cve_id, atual in existentes.items():
            if cve_id not in vistos and atual.presente_no_catalogo:
                atual.presente_no_catalogo = False
                atual.atualizado_em = agora
                atualizados += 1
    elif catalogo.total != len(registros) + rejeitados:
        logger.warning(
            "KEV declara %d entradas, mas trouxe %d", catalogo.total, len(registros) + rejeitados
        )
    return novos, atualizados


class CisaKev:
    manifesto = MANIFESTO

    def coletar(self, sessao: Session, cliente: httpx2.Client) -> ResultadoColeta:
        resposta = cliente.get(URL_FEED)
        resposta.raise_for_status()
        catalogo, registros, rejeitados = interpretar(resposta.json())
        novos, atualizados = gravar(sessao, catalogo, registros, rejeitados, datetime.now(UTC))
        return ResultadoColeta(
            versao_fonte=catalogo.versao,
            itens_lidos=len(registros) + rejeitados,
            itens_novos=novos,
            itens_atualizados=atualizados,
            itens_rejeitados=rejeitados,
        )

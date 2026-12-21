"""Priorização SSVC no modelo da CISA ("CISA Coordinator", versão 2.0.3).

Tabelas copiadas do guia oficial "CISA Stakeholder-Specific Vulnerability Categorization
Guide" (novembro de 2022), conferido em 21/12/2026:
- Tabela 8: Missão e bem-estar a partir de Prevalência na missão x Impacto no bem-estar público.
- Tabela 9: decisão final, 36 linhas.

Os três primeiros pontos de decisão (Exploração, Automatizável, Impacto técnico) vêm da
análise da CISA publicada no Vulnrichment. "Missão e bem-estar" depende de quem usa o
produto afetado: por isso a decisão é calculada para o perfil escolhido por cada pessoa.
"""

from datetime import datetime
from typing import Literal, cast

from pydantic import BaseModel

from panpanzero.modelos import AvaliacaoSsvc

Exploracao = Literal["none", "poc", "active"]
ImpactoTecnico = Literal["partial", "total"]
MissaoBemEstar = Literal["low", "medium", "high"]
Decisao = Literal["Track", "Track*", "Attend", "Act"]
DecisaoFiltro = Literal["Act", "Attend", "Track*", "Track", "sem_avaliacao"]

Prevalencia = Literal["minimal", "support", "essential"]
BemEstar = Literal["minimal", "material", "irreversible"]

# Tabela 8 do guia (a matriz é simétrica nas duas leituras possíveis).
TABELA_MISSAO_BEM_ESTAR: dict[tuple[Prevalencia, BemEstar], MissaoBemEstar] = {
    ("minimal", "minimal"): "low",
    ("minimal", "material"): "medium",
    ("minimal", "irreversible"): "high",
    ("support", "minimal"): "medium",
    ("support", "material"): "medium",
    ("support", "irreversible"): "high",
    ("essential", "minimal"): "high",
    ("essential", "material"): "high",
    ("essential", "irreversible"): "high",
}

# Tabela 9 do guia, linha por linha: (exploração, automatizável, impacto técnico, missão).
_LINHAS: tuple[tuple[Exploracao, bool, ImpactoTecnico, MissaoBemEstar, Decisao], ...] = (
    ("none", False, "partial", "low", "Track"),
    ("none", False, "partial", "medium", "Track"),
    ("none", False, "partial", "high", "Track"),
    ("none", False, "total", "low", "Track"),
    ("none", False, "total", "medium", "Track"),
    ("none", False, "total", "high", "Track*"),
    ("none", True, "partial", "low", "Track"),
    ("none", True, "partial", "medium", "Track"),
    ("none", True, "partial", "high", "Attend"),
    ("none", True, "total", "low", "Track"),
    ("none", True, "total", "medium", "Track"),
    ("none", True, "total", "high", "Attend"),
    ("poc", False, "partial", "low", "Track"),
    ("poc", False, "partial", "medium", "Track"),
    ("poc", False, "partial", "high", "Track*"),
    ("poc", False, "total", "low", "Track"),
    ("poc", False, "total", "medium", "Track*"),
    ("poc", False, "total", "high", "Attend"),
    ("poc", True, "partial", "low", "Track"),
    ("poc", True, "partial", "medium", "Track"),
    ("poc", True, "partial", "high", "Attend"),
    ("poc", True, "total", "low", "Track"),
    ("poc", True, "total", "medium", "Track*"),
    ("poc", True, "total", "high", "Attend"),
    ("active", False, "partial", "low", "Track"),
    ("active", False, "partial", "medium", "Track"),
    ("active", False, "partial", "high", "Attend"),
    ("active", False, "total", "low", "Track"),
    ("active", False, "total", "medium", "Attend"),
    ("active", False, "total", "high", "Act"),
    ("active", True, "partial", "low", "Attend"),
    ("active", True, "partial", "medium", "Attend"),
    ("active", True, "partial", "high", "Act"),
    ("active", True, "total", "low", "Attend"),
    ("active", True, "total", "medium", "Act"),
    ("active", True, "total", "high", "Act"),
)

TABELA_DECISAO: dict[tuple[Exploracao, bool, ImpactoTecnico, MissaoBemEstar], Decisao] = {
    (e, a, t, m): d for e, a, t, m, d in _LINHAS
}

DECISOES: tuple[Decisao, ...] = ("Act", "Attend", "Track*", "Track")


def decidir(
    exploracao: Exploracao,
    automatizavel: bool,
    impacto_tecnico: ImpactoTecnico,
    missao: MissaoBemEstar,
) -> Decisao:
    return TABELA_DECISAO[(exploracao, automatizavel, impacto_tecnico, missao)]


def combinacoes_com(
    decisao: Decisao, missao: MissaoBemEstar
) -> list[tuple[Exploracao, bool, ImpactoTecnico]]:
    """Combinações de pontos da CISA que levam a `decisao` para o perfil `missao`."""
    return [(e, a, t) for (e, a, t, m), d in TABELA_DECISAO.items() if m == missao and d == decisao]


ROTULO_MISSAO: dict[MissaoBemEstar, str] = {"low": "baixo", "medium": "médio", "high": "alto"}


class SsvcOut(BaseModel):
    """Pontos da CISA para uma CVE e a decisão calculada para o perfil escolhido."""

    exploracao: Exploracao  # valor usado na decisão
    exploracao_cisa: Exploracao  # valor publicado pela CISA no Vulnrichment
    automatizavel: bool
    impacto_tecnico: ImpactoTecnico
    missao: MissaoBemEstar
    decisao: Decisao
    avaliada_em: datetime | None


def avaliar(
    avaliacao: AvaliacaoSsvc | None,
    missao: MissaoBemEstar,
    exploracao_confirmada: bool,
) -> SsvcOut | None:
    """Calcula a decisão. None quando a CISA ainda não publicou os pontos SSVC da CVE.

    `exploracao_confirmada`: a CVE está no KEV. A inclusão no catálogo exige evidência
    confiável de exploração, que é a definição de "active" no guia SSVC. Como a análise
    do Vulnrichment pode ser anterior à inclusão no KEV, o valor publicado ("none" ou "poc")
    fica visível, mas a decisão usa "active".
    """
    if (
        avaliacao is None
        or avaliacao.situacao != "avaliada"
        or avaliacao.exploracao not in ("none", "poc", "active")
        or avaliacao.automatizavel is None
        or avaliacao.impacto_tecnico not in ("partial", "total")
    ):
        return None
    publicada = cast(Exploracao, avaliacao.exploracao)
    exploracao: Exploracao = "active" if exploracao_confirmada else publicada
    impacto = cast(ImpactoTecnico, avaliacao.impacto_tecnico)
    return SsvcOut(
        exploracao=exploracao,
        exploracao_cisa=publicada,
        automatizavel=avaliacao.automatizavel,
        impacto_tecnico=impacto,
        missao=missao,
        decisao=decidir(exploracao, avaliacao.automatizavel, impacto, missao),
        avaliada_em=avaliacao.avaliada_em,
    )

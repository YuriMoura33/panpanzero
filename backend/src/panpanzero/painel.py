"""Números e cartões de decisão das visões executiva e técnica, a partir do CISA KEV.

Os cartões seguem regras fixas e explicáveis: cada um diz o que mudou, por que importa,
o que fazer e qual dado sustenta a conclusão. Nada é inventado; sem dado, sem cartão.
"""

from collections import Counter
from datetime import date, datetime, timedelta
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from panpanzero.modelos import ExecucaoColeta, VulnerabilidadeExplorada

SEMANAS_TENDENCIA = 26
FONTE_KEV = "cisa-kev"


class Semana(BaseModel):
    inicio: date
    total: int
    ransomware: int


class FornecedorContagem(BaseModel):
    fornecedor: str
    total: int
    ransomware: int


class Cartao(BaseModel):
    nivel: Literal["rotina", "panpan", "mayday"]
    titulo: str
    o_que_mudou: str
    por_que_importa: str
    o_que_fazer: str
    evidencias: list[str]
    filtro: dict[str, str]  # filtros da visão técnica que mostram as evidências


class ResumoPainel(BaseModel):
    referencia: date
    atualizado_em: datetime | None
    total_catalogo: int
    ultimos_7: int
    anteriores_7: int
    ultimos_30: int
    ransomware_30: int
    media_semanal: float
    semanas: list[Semana]
    fornecedores_30: list[FornecedorContagem]
    cartoes: list[Cartao]


def _inicio_semana(dia: date) -> date:
    return dia - timedelta(days=dia.weekday())  # segunda-feira


def _decimal(valor: float) -> str:
    """8.94 -> "8,9" (vírgula decimal, como no Brasil)."""
    return f"{valor:.1f}".replace(".", ",")


def _lista(itens: list[str], limite: int = 3) -> str:
    if len(itens) <= limite:
        return ", ".join(itens[:-1]) + (" e " if len(itens) > 1 else "") + itens[-1]
    return ", ".join(itens[:limite]) + f" e mais {len(itens) - limite}"


def _cartoes(
    recentes: list[VulnerabilidadeExplorada],
    desde_7: date,
    media_semanal: float,
) -> list[Cartao]:
    cartoes: list[Cartao] = []
    semana = [v for v in recentes if v.data_inclusao >= desde_7]

    com_ransomware = [v for v in semana if v.uso_ransomware_conhecido]
    if com_ransomware:
        produtos = sorted({f"{v.fornecedor} {v.produto}" for v in com_ransomware})
        cartoes.append(
            Cartao(
                nivel="mayday",
                titulo=f"{len(com_ransomware)} falha(s) nova(s) já usadas por ransomware",
                o_que_mudou=f"A CISA confirmou uso em campanhas de ransomware em: "
                f"{_lista(produtos)}.",
                por_que_importa="Ransomware é o incidente de maior impacto para a maioria "
                "das organizações; estas falhas já fazem parte do arsenal dos grupos.",
                o_que_fazer="Verifique hoje se você usa esses produtos. Se usar, aplique a "
                "correção do fabricante ou a mitigação indicada, com prioridade máxima.",
                evidencias=[v.cve_id for v in com_ransomware],
                filtro={"desde": desde_7.isoformat(), "ransomware": "true"},
            )
        )

    por_fornecedor = Counter(v.fornecedor for v in semana)
    if por_fornecedor:
        fornecedor, quantidade = por_fornecedor.most_common(1)[0]
        if quantidade >= 2:
            cves = [v.cve_id for v in semana if v.fornecedor == fornecedor]
            produtos = sorted({v.produto for v in semana if v.fornecedor == fornecedor})
            cartoes.append(
                Cartao(
                    nivel="panpan",
                    titulo=f"{fornecedor}: {quantidade} falhas exploradas em 7 dias",
                    o_que_mudou=f"Entraram no catálogo falhas em {_lista(produtos)}.",
                    por_que_importa="Várias falhas exploradas no mesmo fabricante em poucos "
                    "dias costumam indicar uma campanha ativa contra esses produtos.",
                    o_que_fazer=f"Se você usa {fornecedor}, confira as versões instaladas "
                    "e priorize estas atualizações no próximo ciclo de correção.",
                    evidencias=cves,
                    filtro={"desde": desde_7.isoformat(), "fornecedor": fornecedor},
                )
            )

    if media_semanal > 0 and len(semana) >= 2 * media_semanal and len(semana) >= 4:
        cartoes.append(
            Cartao(
                nivel="panpan",
                titulo="Semana acima do normal",
                o_que_mudou=f"{len(semana)} falhas entraram no catálogo em 7 dias; a média "
                f"das últimas {SEMANAS_TENDENCIA} semanas é {_decimal(media_semanal)}.",
                por_que_importa="Picos costumam acompanhar campanhas em massa contra "
                "equipamentos expostos à internet.",
                o_que_fazer="Reserve capacidade da equipe para correções fora do ciclo "
                "normal nesta semana.",
                evidencias=[v.cve_id for v in semana],
                filtro={"desde": desde_7.isoformat()},
            )
        )

    if not cartoes:
        cartoes.append(
            Cartao(
                nivel="rotina",
                titulo="Semana dentro do normal",
                o_que_mudou=f"{len(semana)} falha(s) entrou(aram) no catálogo em 7 dias, "
                "sem uso confirmado em ransomware.",
                por_que_importa="Não há sinal de campanha concentrada nos dados da CISA.",
                o_que_fazer="Siga o ciclo normal de correções e confira a lista técnica.",
                evidencias=[v.cve_id for v in semana],
                filtro={"desde": desde_7.isoformat()},
            )
        )
    return cartoes[:3]


def resumo(sessao: Session, referencia: date) -> ResumoPainel:
    inicio = _inicio_semana(referencia) - timedelta(weeks=SEMANAS_TENDENCIA - 1)
    ativos = VulnerabilidadeExplorada.presente_no_catalogo.is_(True)
    recentes = list(
        sessao.scalars(
            select(VulnerabilidadeExplorada).where(
                ativos,
                VulnerabilidadeExplorada.data_inclusao >= inicio,
                VulnerabilidadeExplorada.data_inclusao <= referencia,
            )
        )
    )
    total = sessao.scalar(select(func.count()).where(ativos)) or 0

    desde_7 = referencia - timedelta(days=6)
    desde_14 = referencia - timedelta(days=13)
    desde_30 = referencia - timedelta(days=29)
    ultimos_30 = [v for v in recentes if v.data_inclusao >= desde_30]

    semanas = {inicio + timedelta(weeks=i): [0, 0] for i in range(SEMANAS_TENDENCIA)}
    for v in recentes:
        contagem = semanas[_inicio_semana(v.data_inclusao)]
        contagem[0] += 1
        contagem[1] += 1 if v.uso_ransomware_conhecido else 0
    media = sum(t for t, _ in semanas.values()) / SEMANAS_TENDENCIA

    fornecedores: dict[str, list[int]] = {}
    for v in ultimos_30:
        contagem = fornecedores.setdefault(v.fornecedor, [0, 0])
        contagem[0] += 1
        contagem[1] += 1 if v.uso_ransomware_conhecido else 0

    ultima = sessao.scalar(
        select(ExecucaoColeta.concluida_em)
        .where(ExecucaoColeta.fonte == FONTE_KEV, ExecucaoColeta.status == "sucesso")
        .order_by(ExecucaoColeta.concluida_em.desc())
        .limit(1)
    )
    return ResumoPainel(
        referencia=referencia,
        atualizado_em=ultima,
        total_catalogo=total,
        ultimos_7=sum(1 for v in recentes if v.data_inclusao >= desde_7),
        anteriores_7=sum(1 for v in recentes if desde_14 <= v.data_inclusao < desde_7),
        ultimos_30=len(ultimos_30),
        ransomware_30=sum(1 for v in ultimos_30 if v.uso_ransomware_conhecido),
        media_semanal=round(media, 1),
        semanas=[Semana(inicio=d, total=t, ransomware=r) for d, (t, r) in semanas.items()],
        fornecedores_30=[
            FornecedorContagem(fornecedor=f, total=t, ransomware=r)
            for f, (t, r) in sorted(fornecedores.items(), key=lambda i: (-i[1][0], i[0]))[:8]
        ],
        cartoes=_cartoes(recentes, desde_7, media),
    )

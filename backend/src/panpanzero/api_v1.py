"""API pública v1: fontes, vulnerabilidades exploradas e análises de e-mail e de indicadores."""

import csv
import io
from collections.abc import Iterator
from datetime import UTC, date, datetime
from typing import Annotated

import httpx2
from fastapi import APIRouter, Depends, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel
from sqlalchemy import Select, and_, false, func, or_, select
from sqlalchemy.orm import Session

from panpanzero.analise_email import LIMITE_BYTES, EmailInvalidoError, ResultadoAnalise, analisar
from panpanzero.analise_indicador import ResultadoIndicador, analisar_indicador
from panpanzero.coleta import criar_cliente
from panpanzero.db import obter_sessao
from panpanzero.fontes import FONTES
from panpanzero.fontes.cisa_kev import MANIFESTO as MANIFESTO_KEV
from panpanzero.indicadores import IndicadorInvalidoError
from panpanzero.modelos import AvaliacaoSsvc, ExecucaoColeta, VulnerabilidadeExplorada
from panpanzero.painel import ResumoPainel, resumo
from panpanzero.reputacao import PLUGINS
from panpanzero.ssvc import DecisaoFiltro, MissaoBemEstar, SsvcOut, avaliar, combinacoes_com

router = APIRouter(prefix="/v1")
SessaoDep = Annotated[Session, Depends(obter_sessao)]


class Coleta(BaseModel):
    concluida_em: datetime
    status: str
    versao_fonte: str | None
    itens_lidos: int


class FonteOut(BaseModel):
    id: str
    nome: str
    descricao: str
    url: str
    termos_url: str
    licenca: str
    licenca_url: str
    atribuicao: str
    redistribuivel: bool
    admiralty: str
    intervalo_coleta_segundos: int
    verificado_em: date
    ultima_coleta: Coleta | None
    ultima_coleta_com_sucesso: Coleta | None


class Atribuicao(BaseModel):
    fonte: str
    texto: str
    licenca: str
    licenca_url: str


class VulnerabilidadeOut(BaseModel):
    cve_id: str
    fornecedor: str
    produto: str
    nome: str
    descricao: str
    acao_requerida: str
    data_inclusao: date
    prazo: date
    uso_ransomware_conhecido: bool | None
    triagem_forense: bool | None
    cwes: list[str]
    presente_no_catalogo: bool
    atualizado_em: datetime
    ssvc: SsvcOut | None = None


class PaginaVulnerabilidades(BaseModel):
    total: int
    limite: int
    deslocamento: int
    atribuicao: Atribuicao
    itens: list[VulnerabilidadeOut]


def _ultima(sessao: Session, fonte: str, somente_sucesso: bool) -> Coleta | None:
    consulta = select(ExecucaoColeta).where(ExecucaoColeta.fonte == fonte)
    if somente_sucesso:
        consulta = consulta.where(ExecucaoColeta.status == "sucesso")
    execucao = sessao.scalars(
        consulta.order_by(ExecucaoColeta.concluida_em.desc(), ExecucaoColeta.id.desc()).limit(1)
    ).first()
    if execucao is None:
        return None
    return Coleta(
        concluida_em=execucao.concluida_em,
        status=execucao.status,
        versao_fonte=execucao.versao_fonte,
        itens_lidos=execucao.itens_lidos,
    )


@router.get("/fontes", response_model=list[FonteOut], tags=["proveniência"])
def listar_fontes(sessao: SessaoDep) -> list[FonteOut]:
    """Fontes usadas, com licença, confiabilidade e data da última coleta."""
    saida = []
    for fonte in FONTES.values():
        m = fonte.manifesto
        saida.append(
            FonteOut(
                id=m.id,
                nome=m.nome,
                descricao=m.descricao,
                url=m.url,
                termos_url=m.termos_url,
                licenca=m.licenca,
                licenca_url=m.licenca_url,
                atribuicao=m.atribuicao,
                redistribuivel=m.redistribuivel,
                admiralty=m.admiralty,
                intervalo_coleta_segundos=int(m.intervalo_coleta.total_seconds()),
                verificado_em=m.verificado_em,
                ultima_coleta=_ultima(sessao, m.id, somente_sucesso=False),
                ultima_coleta_com_sucesso=_ultima(sessao, m.id, somente_sucesso=True),
            )
        )
    return saida


def _filtrar_exploradas(
    desde: date | None,
    ate: date | None,
    ransomware: bool | None,
    fornecedor: str | None,
    busca: str | None,
    incluir_retiradas: bool,
    decisao: DecisaoFiltro | None = None,
    missao: MissaoBemEstar = "medium",
) -> Select[tuple[VulnerabilidadeExplorada, AvaliacaoSsvc]]:
    v = VulnerabilidadeExplorada
    a = AvaliacaoSsvc
    consulta = select(v, a).outerjoin(a, a.cve_id == v.cve_id)
    if decisao == "sem_avaliacao":
        consulta = consulta.where(or_(a.cve_id.is_(None), a.situacao != "avaliada"))
    elif decisao is not None:
        # No KEV a exploração é confirmada: vale "active" (veja ssvc.avaliar).
        # Entradas retiradas do catálogo usam o valor publicado pela CISA.
        condicoes = [
            and_(
                or_(
                    and_(v.presente_no_catalogo.is_(True), exploracao == "active"),
                    and_(v.presente_no_catalogo.is_(False), a.exploracao == exploracao),
                ),
                a.automatizavel.is_(automatizavel),
                a.impacto_tecnico == impacto,
            )
            for exploracao, automatizavel, impacto in combinacoes_com(decisao, missao)
        ]
        consulta = consulta.where(a.situacao == "avaliada", or_(false(), *condicoes))
    if not incluir_retiradas:
        consulta = consulta.where(v.presente_no_catalogo.is_(True))
    if desde is not None:
        consulta = consulta.where(v.data_inclusao >= desde)
    if ate is not None:
        consulta = consulta.where(v.data_inclusao <= ate)
    if ransomware is not None:
        consulta = consulta.where(v.uso_ransomware_conhecido.is_(ransomware))
    if fornecedor:
        consulta = consulta.where(func.lower(v.fornecedor) == fornecedor.strip().lower())
    if busca and (termo := busca.strip().lower()):
        # Curingas do LIKE digitados pela pessoa são procurados como texto comum.
        escapado = termo.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        padrao = f"%{escapado}%"
        consulta = consulta.where(
            or_(
                func.lower(v.cve_id).like(padrao, escape="\\"),
                func.lower(v.fornecedor).like(padrao, escape="\\"),
                func.lower(v.produto).like(padrao, escape="\\"),
                func.lower(v.nome).like(padrao, escape="\\"),
            )
        )
    return consulta.order_by(v.data_inclusao.desc(), v.cve_id.desc())


Desde = Annotated[date | None, Query(description="incluídas a partir desta data")]
Ate = Annotated[date | None, Query(description="incluídas até esta data")]
Ransomware = Annotated[bool | None, Query(description="só as com uso em ransomware confirmado")]
Fornecedor = Annotated[str | None, Query(max_length=200)]
Busca = Annotated[
    str | None, Query(max_length=100, description="texto no CVE, fabricante, produto ou nome")
]
IncluirRetiradas = Annotated[bool, Query(description="inclui entradas retiradas do catálogo")]
FiltroDecisao = Annotated[
    DecisaoFiltro | None, Query(description="decisão SSVC para o perfil de missão escolhido")
]
Missao = Annotated[
    MissaoBemEstar,
    Query(description="SSVC: impacto na sua missão e no bem-estar (low, medium ou high)"),
]


def _atribuicao_kev() -> Atribuicao:
    return Atribuicao(
        fonte=MANIFESTO_KEV.nome,
        texto=MANIFESTO_KEV.atribuicao,
        licenca=MANIFESTO_KEV.licenca,
        licenca_url=MANIFESTO_KEV.licenca_url,
    )


@router.get(
    "/vulnerabilidades/exploradas",
    response_model=PaginaVulnerabilidades,
    tags=["vulnerabilidades"],
)
def listar_exploradas(
    sessao: SessaoDep,
    desde: Desde = None,
    ate: Ate = None,
    ransomware: Ransomware = None,
    fornecedor: Fornecedor = None,
    busca: Busca = None,
    incluir_retiradas: IncluirRetiradas = False,
    decisao: FiltroDecisao = None,
    missao: Missao = "medium",
    limite: Annotated[int, Query(ge=1, le=200)] = 50,
    deslocamento: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> PaginaVulnerabilidades:
    """Vulnerabilidades com exploração ativa confirmada, das mais recentes para as mais antigas."""
    consulta = _filtrar_exploradas(
        desde, ate, ransomware, fornecedor, busca, incluir_retiradas, decisao, missao
    )
    total = sessao.scalar(select(func.count()).select_from(consulta.order_by(None).subquery())) or 0
    linhas = sessao.execute(consulta.limit(limite).offset(deslocamento)).all()
    return PaginaVulnerabilidades(
        total=total,
        limite=limite,
        deslocamento=deslocamento,
        atribuicao=_atribuicao_kev(),
        itens=[_saida(v, a, missao) for v, a in linhas],
    )


def _saida(
    v: VulnerabilidadeExplorada, a: AvaliacaoSsvc | None, missao: MissaoBemEstar
) -> VulnerabilidadeOut:
    saida = VulnerabilidadeOut.model_validate(v, from_attributes=True)
    saida.ssvc = avaliar(a, missao, v.presente_no_catalogo)
    return saida


LIMITE_CSV = 5000
COLUNAS_CSV = [
    "cve_id", "fornecedor", "produto", "nome", "data_inclusao", "prazo",
    "uso_ransomware_conhecido", "acao_requerida",
]  # fmt: skip
COLUNAS_CSV_SSVC = [
    "ssvc_exploracao", "ssvc_automatizavel", "ssvc_impacto_tecnico", "ssvc_missao", "ssvc_decisao",
]  # fmt: skip


@router.get(
    "/vulnerabilidades/exploradas.csv",
    response_class=Response,
    tags=["vulnerabilidades"],
    responses={200: {"content": {"text/csv": {}}}},
)
def exportar_exploradas(
    sessao: SessaoDep,
    desde: Desde = None,
    ate: Ate = None,
    ransomware: Ransomware = None,
    fornecedor: Fornecedor = None,
    busca: Busca = None,
    incluir_retiradas: IncluirRetiradas = False,
    decisao: FiltroDecisao = None,
    missao: Missao = "medium",
) -> Response:
    """Exporta a seleção em CSV (até 5.000 linhas). KEV e Vulnrichment são CC0."""
    consulta = _filtrar_exploradas(
        desde, ate, ransomware, fornecedor, busca, incluir_retiradas, decisao, missao
    )
    saida = io.StringIO()
    escritor = csv.writer(saida, lineterminator="\n")
    escritor.writerow(COLUNAS_CSV + COLUNAS_CSV_SSVC)
    for v, a in sessao.execute(consulta.limit(LIMITE_CSV)):
        s = avaliar(a, missao, v.presente_no_catalogo)
        linha = [getattr(v, c) for c in COLUNAS_CSV] + (
            [s.exploracao, s.automatizavel, s.impacto_tecnico, s.missao, s.decisao]
            if s
            else ["", "", "", missao, ""]
        )
        # Evita que planilhas interpretem textos como fórmulas (injeção de CSV).
        escritor.writerow(
            ["'" + x if isinstance(x, str) and x and x[0] in "=+-@\t\r" else x for x in linha]
        )
    return Response(
        content=saida.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="cisa-kev-panpanzero.csv"'},
    )


@router.get("/painel/resumo", response_model=ResumoPainel, tags=["painel"])
def resumo_painel(
    sessao: SessaoDep,
    referencia: Annotated[
        date | None, Query(description="data de referência (padrão: hoje, em UTC)")
    ] = None,
    missao: Missao = "medium",
) -> ResumoPainel:
    """Números, tendência semanal e cartões de decisão a partir do CISA KEV e do SSVC."""
    return resumo(sessao, referencia or datetime.now(UTC).date(), missao)


@router.post("/analise/email", response_model=ResultadoAnalise, tags=["análise"])
async def analisar_email(arquivo: UploadFile) -> ResultadoAnalise:
    """Analisa um e-mail (.eml) e diz se parece malicioso, e por quê.

    A mensagem é analisada em memória e descartada: nada é gravado.
    """
    dados = await arquivo.read(LIMITE_BYTES + 1)
    if len(dados) > LIMITE_BYTES:
        raise HTTPException(status_code=413, detail="O arquivo passa de 10 MB.")
    try:
        return analisar(dados)
    except EmailInvalidoError as erro:
        raise HTTPException(
            status_code=422, detail=f"Não parece um e-mail no formato .eml: {erro}."
        ) from erro


def obter_cliente_http() -> Iterator[httpx2.Client]:
    with criar_cliente() as cliente:
        yield cliente


ClienteHttpDep = Annotated[httpx2.Client, Depends(obter_cliente_http)]


@router.get("/analise/indicador", response_model=ResultadoIndicador, tags=["análise"])
def consultar_indicador(
    sessao: SessaoDep,
    cliente: ClienteHttpDep,
    valor: Annotated[str, Query(min_length=1, max_length=2048)],
) -> ResultadoIndicador:
    """Consulta um IP, domínio, URL ou hash nas fontes de reputação de uso público.

    O indicador não é gravado.
    """
    try:
        return analisar_indicador(valor, sessao, cliente, PLUGINS)
    except IndicadorInvalidoError as erro:
        raise HTTPException(status_code=422, detail=str(erro)) from erro

"""API pública v1: fontes, vulnerabilidades exploradas e análises de e-mail e de indicadores."""

from collections.abc import Iterator
from datetime import date, datetime
from typing import Annotated

import httpx2
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from panpanzero.analise_email import LIMITE_BYTES, EmailInvalidoError, ResultadoAnalise, analisar
from panpanzero.analise_indicador import ResultadoIndicador, analisar_indicador
from panpanzero.coleta import criar_cliente
from panpanzero.db import obter_sessao
from panpanzero.fontes import FONTES
from panpanzero.fontes.cisa_kev import MANIFESTO as MANIFESTO_KEV
from panpanzero.indicadores import IndicadorInvalidoError
from panpanzero.modelos import ExecucaoColeta, VulnerabilidadeExplorada
from panpanzero.reputacao import PLUGINS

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


@router.get(
    "/vulnerabilidades/exploradas",
    response_model=PaginaVulnerabilidades,
    tags=["vulnerabilidades"],
)
def listar_exploradas(
    sessao: SessaoDep,
    desde: Annotated[date | None, Query(description="incluídas a partir desta data")] = None,
    ransomware: Annotated[
        bool | None, Query(description="só as com uso em ransomware confirmado")
    ] = None,
    fornecedor: Annotated[str | None, Query(max_length=200)] = None,
    incluir_retiradas: Annotated[
        bool, Query(description="inclui entradas retiradas do catálogo")
    ] = False,
    limite: Annotated[int, Query(ge=1, le=200)] = 50,
    deslocamento: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> PaginaVulnerabilidades:
    """Vulnerabilidades com exploração ativa confirmada, das mais recentes para as mais antigas."""
    consulta = select(VulnerabilidadeExplorada)
    if not incluir_retiradas:
        consulta = consulta.where(VulnerabilidadeExplorada.presente_no_catalogo.is_(True))
    if desde is not None:
        consulta = consulta.where(VulnerabilidadeExplorada.data_inclusao >= desde)
    if ransomware is not None:
        consulta = consulta.where(VulnerabilidadeExplorada.uso_ransomware_conhecido.is_(ransomware))
    if fornecedor:
        consulta = consulta.where(
            func.lower(VulnerabilidadeExplorada.fornecedor) == fornecedor.strip().lower()
        )
    total = sessao.scalar(select(func.count()).select_from(consulta.subquery())) or 0
    itens = sessao.scalars(
        consulta.order_by(
            VulnerabilidadeExplorada.data_inclusao.desc(),
            VulnerabilidadeExplorada.cve_id.desc(),
        )
        .limit(limite)
        .offset(deslocamento)
    ).all()
    return PaginaVulnerabilidades(
        total=total,
        limite=limite,
        deslocamento=deslocamento,
        atribuicao=Atribuicao(
            fonte=MANIFESTO_KEV.nome,
            texto=MANIFESTO_KEV.atribuicao,
            licenca=MANIFESTO_KEV.licenca,
            licenca_url=MANIFESTO_KEV.licenca_url,
        ),
        itens=[VulnerabilidadeOut.model_validate(v, from_attributes=True) for v in itens],
    )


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

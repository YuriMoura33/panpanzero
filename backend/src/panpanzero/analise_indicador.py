"""Consulta um indicador (IP, domínio, URL ou hash) nas fontes de reputação habilitadas.

Privacidade: o indicador não é gravado. Só o resultado de cada fonte fica num cache em
memória, por pouco tempo, para não repetir a mesma consulta a serviços gratuitos.
"""

import time
from collections.abc import Mapping
from typing import Literal

import httpx2
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from panpanzero.indicadores import Indicador, identificar
from panpanzero.modelos import VulnerabilidadeExplorada
from panpanzero.reputacao import PluginReputacao, ResultadoFonte

CACHE_SEGUNDOS = 3600
_cache: dict[tuple[str, str], tuple[float, ResultadoFonte]] = {}


class CveExplorada(BaseModel):
    cve_id: str
    nome: str
    uso_ransomware_conhecido: bool | None


class FonteNaoConsultada(BaseModel):
    nome: str
    motivo: str


class VereditoIndicador(BaseModel):
    classificacao: Literal["malicioso", "suspeito", "exposto", "sem_registros", "nao_verificado"]
    resumo: str


class ResultadoIndicador(BaseModel):
    indicador: Indicador
    veredito: VereditoIndicador
    resultados: list[ResultadoFonte]
    cves_exploradas: list[CveExplorada]
    fontes_nao_consultadas: list[FonteNaoConsultada]
    limitacoes: list[str]


def limpar_cache() -> None:
    _cache.clear()


def _consultar(
    plugin: PluginReputacao, indicador: Indicador, cliente: httpx2.Client
) -> ResultadoFonte:
    chave = (plugin.manifesto.id, f"{indicador.tipo}:{indicador.valor}")
    agora = time.monotonic()
    if (guardado := _cache.get(chave)) and agora - guardado[0] < CACHE_SEGUNDOS:
        return guardado[1]
    resultado = plugin.consultar(indicador, cliente)
    if resultado.avaliacao != "erro":  # falhas não ficam em cache
        _cache[chave] = (agora, resultado)
    return resultado


def _cves_exploradas(sessao: Session, resultados: list[ResultadoFonte]) -> list[CveExplorada]:
    ids = sorted({v for r in resultados for v in r.dados.get("vulns", []) if isinstance(v, str)})
    if not ids:
        return []
    linhas = sessao.scalars(
        select(VulnerabilidadeExplorada)
        .where(VulnerabilidadeExplorada.cve_id.in_(ids[:500]))
        .order_by(VulnerabilidadeExplorada.cve_id)
    )
    return [
        CveExplorada(
            cve_id=v.cve_id, nome=v.nome, uso_ransomware_conhecido=v.uso_ransomware_conhecido
        )
        for v in linhas
    ]


def _veredito(resultados: list[ResultadoFonte], cves: list[CveExplorada]) -> VereditoIndicador:
    avaliacoes = {r.avaliacao for r in resultados}
    if "malicioso" in avaliacoes:
        return VereditoIndicador(
            classificacao="malicioso",
            resumo="Ao menos uma fonte classifica este indicador como malicioso. Bloqueie e "
            "verifique se algum equipamento da sua rede se comunicou com ele.",
        )
    if "suspeito" in avaliacoes:
        return VereditoIndicador(
            classificacao="suspeito",
            resumo="Há sinais de risco associados a este indicador. Trate com cautela e "
            "confira os detalhes de cada fonte.",
        )
    if cves or "exposicao" in avaliacoes:
        resumo = "Este endereço expõe serviços com vulnerabilidades conhecidas."
        if cves:
            resumo += f" {len(cves)} delas são exploradas ativamente (CISA KEV)."
        return VereditoIndicador(
            classificacao="exposto",
            resumo=resumo + " Exposição não é prova de atividade maliciosa.",
        )
    if avaliacoes & {"sem_sinais", "sem_registro"}:
        return VereditoIndicador(
            classificacao="sem_registros",
            resumo="As fontes consultadas não têm registros de risco para este indicador. "
            "Isso não garante que ele seja seguro.",
        )
    return VereditoIndicador(
        classificacao="nao_verificado",
        resumo="Nenhuma fonte pôde ser consultada para este tipo de indicador.",
    )


def analisar_indicador(
    texto: str,
    sessao: Session,
    cliente: httpx2.Client,
    plugins: Mapping[str, PluginReputacao],
    *,
    pessoal: bool = False,
) -> ResultadoIndicador:
    """Consulta as fontes. Com `pessoal=True` (só o dono, ADR 0010), inclui as de uso pessoal."""
    indicador = identificar(texto)
    resultados: list[ResultadoFonte] = []
    nao_consultadas: list[FonteNaoConsultada] = []
    for plugin in plugins.values():
        manifesto = plugin.manifesto
        if not manifesto.uso_publico and not pessoal:
            nao_consultadas.append(
                FonteNaoConsultada(
                    nome=manifesto.nome,
                    motivo="Disponível só no modo pessoal, para o dono da instalação.",
                )
            )
        elif indicador.tipo not in manifesto.tipos:
            nao_consultadas.append(
                FonteNaoConsultada(
                    nome=manifesto.nome, motivo="Não consulta este tipo de indicador."
                )
            )
        elif not plugin.configurado():
            nao_consultadas.append(
                FonteNaoConsultada(
                    nome=manifesto.nome, motivo="A chave de API não está configurada no servidor."
                )
            )
        else:
            resultados.append(_consultar(plugin, indicador, cliente))

    limitacoes = []
    if not resultados and not pessoal:
        limitacoes.append(
            "Ainda não há fonte pública habilitada para este tipo de indicador. As bases do "
            "abuse.ch (hashes, URLs e domínios) entram assim que o uso for autorizado."
        )
    if not resultados and pessoal:
        limitacoes.append("Nenhuma fonte configurada consulta este tipo de indicador.")
    if any(r.avaliacao == "erro" for r in resultados):
        limitacoes.append(
            "Alguma fonte não respondeu ou recusou a consulta. Veja o motivo no cartão dela."
        )

    cves = _cves_exploradas(sessao, resultados)
    return ResultadoIndicador(
        indicador=indicador,
        veredito=_veredito(resultados, cves),
        resultados=resultados,
        cves_exploradas=cves,
        fontes_nao_consultadas=nao_consultadas,
        limitacoes=limitacoes,
    )

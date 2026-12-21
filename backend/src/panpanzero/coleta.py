"""Executa as coletas e registra cada execução.

Uso:
    panpanzero-coletar cisa-kev          # uma coleta
    panpanzero-coletar --todas --repetir # todas as fontes, em ciclo
"""

import argparse
import logging
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime

import httpx2
from sqlalchemy.orm import Session

from panpanzero import alertas
from panpanzero.config import get_settings
from panpanzero.db import fabrica_sessoes
from panpanzero.fontes import FONTES, Fonte
from panpanzero.modelos import ExecucaoColeta

logger = logging.getLogger("panpanzero.coleta")


def criar_cliente() -> httpx2.Client:
    settings = get_settings()
    return httpx2.Client(
        timeout=settings.http_timeout_segundos,
        headers={"User-Agent": settings.user_agent},
        follow_redirects=True,
    )


def executar(
    fabrica: Callable[[], Session], fonte: Fonte, cliente: httpx2.Client
) -> ExecucaoColeta:
    """Roda uma coleta. Em caso de erro, descarta os dados parciais e registra a falha."""
    inicio = datetime.now(UTC)
    with fabrica() as sessao:
        try:
            resultado = fonte.coletar(sessao, cliente)
            execucao = ExecucaoColeta(
                fonte=fonte.manifesto.id,
                iniciada_em=inicio,
                concluida_em=datetime.now(UTC),
                status="sucesso",
                versao_fonte=resultado.versao_fonte,
                itens_lidos=resultado.itens_lidos,
                itens_novos=resultado.itens_novos,
                itens_atualizados=resultado.itens_atualizados,
                itens_rejeitados=resultado.itens_rejeitados,
            )
        except Exception as erro:
            sessao.rollback()
            logger.exception("coleta de %s falhou", fonte.manifesto.id)
            execucao = ExecucaoColeta(
                fonte=fonte.manifesto.id,
                iniciada_em=inicio,
                concluida_em=datetime.now(UTC),
                status="falha",
                erro=f"{type(erro).__name__}: {erro}"[:2000],
            )
        sessao.add(execucao)
        sessao.commit()
    logger.info(
        "%s: %s (lidos=%d novos=%d atualizados=%d rejeitados=%d)",
        execucao.fonte,
        execucao.status,
        execucao.itens_lidos,
        execucao.itens_novos,
        execucao.itens_atualizados,
        execucao.itens_rejeitados,
    )
    return execucao


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Coleta dados das fontes do Pan-Pan Zero.")
    parser.add_argument(
        "fontes", nargs="*", metavar="FONTE", help=f"fontes a coletar: {', '.join(FONTES)}"
    )
    parser.add_argument("--todas", action="store_true", help="coleta todas as fontes")
    parser.add_argument(
        "--repetir",
        action="store_true",
        help="repete as coletas no intervalo definido por cada fonte",
    )
    args = parser.parse_args(argv)

    ids = list(FONTES) if args.todas else args.fontes
    if not ids:
        parser.error("informe uma fonte ou use --todas")
    desconhecidas = [i for i in ids if i not in FONTES]
    if desconhecidas:
        parser.error(f"fonte desconhecida: {', '.join(desconhecidas)}")
    selecionadas = [FONTES[i] for i in ids]
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    # Uma linha por requisição polui o log de fontes consultadas CVE a CVE.
    logging.getLogger("httpx2").setLevel(logging.WARNING)

    with criar_cliente() as cliente:
        while True:
            execucoes = [executar(fabrica_sessoes(), fonte, cliente) for fonte in selecionadas]
            try:
                alertas.processar(fabrica_sessoes())
            except Exception:  # um alerta com problema não pode parar as coletas
                logger.exception("envio de alertas falhou")
            if not args.repetir:
                return 0 if all(e.status == "sucesso" for e in execucoes) else 1
            espera = min(f.manifesto.intervalo_coleta for f in selecionadas).total_seconds()
            logger.info("próxima coleta em %.0f minutos", espera / 60)
            time.sleep(espera)


if __name__ == "__main__":
    sys.exit(main())

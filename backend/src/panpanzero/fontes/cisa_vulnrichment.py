"""Coletor dos pontos SSVC da CISA (Vulnrichment) para as CVEs do catálogo KEV.

Termos verificados em 21/12/2026: o repositório github.com/cisagov/vulnrichment é CC0 1.0.
Cada CVE é um arquivo JSON (formato CVE 5) com um contêiner ADP "CISA ADP Vulnrichment"
que traz, em metrics[].other (type "ssvc"), os pontos Exploitation, Automatable e
Technical Impact. Detalhes em docs/fontes/README.md.

Consulta só as CVEs do KEV, aos poucos (no máximo LOTE por execução), e reconsulta cada
uma depois de REVISAO, porque a CISA atualiza as análises.
"""

import logging
import re
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from panpanzero.fontes.base import Manifesto, ResultadoColeta
from panpanzero.modelos import AvaliacaoSsvc, VulnerabilidadeExplorada

logger = logging.getLogger(__name__)

URL_BASE = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
LOTE = 400
REVISAO = timedelta(days=7)
REVISAO_SEM_AVALIACAO = timedelta(days=1)

MANIFESTO = Manifesto(
    id="cisa-vulnrichment",
    nome="CISA Vulnrichment (SSVC)",
    descricao="Pontos de decisão SSVC publicados pela CISA para cada CVE.",
    url="https://github.com/cisagov/vulnrichment",
    termos_url="https://github.com/cisagov/vulnrichment/blob/develop/LICENSE",
    licenca="CC0 1.0",
    licenca_url="https://creativecommons.org/publicdomain/zero/1.0/",
    atribuicao="Fonte: CISA Vulnrichment",
    redistribuivel=True,
    admiralty="A2",
    intervalo_coleta=timedelta(hours=6),
    verificado_em=date(2026, 12, 21),
)

_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,19})$")


def url_do_registro(cve_id: str) -> str:
    """CVE-2024-3400 -> .../2024/3xxx/CVE-2024-3400.json (pasta = número // 1000)."""
    achado = _CVE.match(cve_id)
    if not achado:
        raise ValueError(f"identificador de CVE inválido: {cve_id!r}")
    ano, numero = achado.groups()
    return f"{URL_BASE}/{ano}/{int(numero) // 1000}xxx/{cve_id}.json"


class PontosSsvc(BaseModel):
    model_config = ConfigDict(frozen=True)

    exploracao: str = Field(pattern=r"^(none|poc|active)$")
    automatizavel: bool
    impacto_tecnico: str = Field(pattern=r"^(partial|total)$")
    versao: str | None = None
    avaliada_em: datetime | None = None


_AUTOMATIZAVEL = {"yes": True, "no": False}


def extrair_ssvc(registro: Any) -> PontosSsvc | None:
    """Acha o bloco SSVC da CISA num registro CVE 5. None se não houver."""
    adps = registro.get("containers", {}).get("adp", []) if isinstance(registro, dict) else []
    for adp in adps:
        if adp.get("providerMetadata", {}).get("shortName") != "CISA-ADP":
            continue
        for metrica in adp.get("metrics", []):
            outro = metrica.get("other") or {}
            if outro.get("type") != "ssvc":
                continue
            conteudo = outro.get("content") or {}
            opcoes: dict[str, str] = {}
            for opcao in conteudo.get("options", []):
                opcoes.update(opcao)
            try:
                return PontosSsvc(
                    exploracao=str(opcoes.get("Exploitation", "")).lower(),
                    automatizavel=_AUTOMATIZAVEL[str(opcoes.get("Automatable", "")).lower()],
                    impacto_tecnico=str(opcoes.get("Technical Impact", "")).lower(),
                    versao=conteudo.get("version"),
                    avaliada_em=conteudo.get("timestamp"),
                )
            except (KeyError, ValidationError) as erro:
                raise ValueError(f"bloco SSVC inesperado: {opcoes}") from erro
    return None


def pendentes(sessao: Session, agora: datetime, lote: int = LOTE) -> list[str]:
    """CVEs do KEV ainda não consultadas ou com consulta vencida, das mais recentes primeiro."""
    vistas = {a.cve_id: a for a in sessao.scalars(select(AvaliacaoSsvc))}
    cves = sessao.scalars(
        select(VulnerabilidadeExplorada.cve_id)
        .where(VulnerabilidadeExplorada.presente_no_catalogo.is_(True))
        .order_by(VulnerabilidadeExplorada.data_inclusao.desc())
    )
    nunca: list[str] = []
    vencidas: list[tuple[datetime, str]] = []
    for cve_id in cves:
        atual = vistas.get(cve_id)
        if atual is None:
            nunca.append(cve_id)
            continue
        prazo = REVISAO if atual.situacao == "avaliada" else REVISAO_SEM_AVALIACAO
        if agora - atual.verificada_em >= prazo:
            vencidas.append((atual.verificada_em, cve_id))
    return (nunca + [c for _, c in sorted(vencidas)])[:lote]


class CisaVulnrichment:
    manifesto = MANIFESTO

    def coletar(self, sessao: Session, cliente: httpx2.Client) -> ResultadoColeta:
        agora = datetime.now(UTC)
        fila = pendentes(sessao, agora)
        novos = atualizados = rejeitados = 0
        for cve_id in fila:
            try:
                resposta = cliente.get(url_do_registro(cve_id))
                if resposta.status_code == 404:
                    pontos = None
                else:
                    resposta.raise_for_status()
                    pontos = extrair_ssvc(resposta.json())
            except (httpx2.HTTPError, ValueError) as erro:
                rejeitados += 1
                logger.warning("Vulnrichment: %s não lido (%s)", cve_id, erro)
                continue
            n, a = _gravar(sessao, cve_id, pontos, agora)
            novos += n
            atualizados += a
        if fila and rejeitados == len(fila):
            raise RuntimeError(f"nenhuma das {len(fila)} consultas ao Vulnrichment funcionou")
        return ResultadoColeta(
            versao_fonte=None,
            itens_lidos=len(fila),
            itens_novos=novos,
            itens_atualizados=atualizados,
            itens_rejeitados=rejeitados,
        )


def _gravar(
    sessao: Session, cve_id: str, pontos: PontosSsvc | None, agora: datetime
) -> tuple[int, int]:
    valores: dict[str, Any] = {
        "situacao": "avaliada" if pontos else "sem_avaliacao",
        "exploracao": pontos.exploracao if pontos else None,
        "automatizavel": pontos.automatizavel if pontos else None,
        "impacto_tecnico": pontos.impacto_tecnico if pontos else None,
        "versao": pontos.versao if pontos else None,
        "avaliada_em": pontos.avaliada_em if pontos else None,
    }
    atual = sessao.get(AvaliacaoSsvc, cve_id)
    if atual is None:
        sessao.add(AvaliacaoSsvc(cve_id=cve_id, verificada_em=agora, **valores))
        return 1, 0
    mudou = any(getattr(atual, campo) != valor for campo, valor in valores.items())
    for campo, valor in valores.items():
        setattr(atual, campo, valor)
    atual.verificada_em = agora
    return 0, int(mudou)

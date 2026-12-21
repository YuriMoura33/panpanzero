"""VirusTotal (API v3 pública): resultado dos motores antivírus para hash, IP, domínio ou URL.

Uso só pessoal: os termos da API pública proíbem o uso em produtos ou serviços comerciais
e em fluxos de empresa que não contribuem arquivos novos. Por isso a fonte só aparece no
modo pessoal, para o dono da instalação, com a chave dele (ADR 0010).

Nada é enviado ao VirusTotal além do identificador: não há upload de arquivo nem pedido
de nova varredura de URL. Um indicador que o VirusTotal nunca viu volta como "sem registro".
"""

import base64
from datetime import UTC, date, datetime
from typing import Any
from urllib.parse import quote

import httpx2

from panpanzero.config import get_settings
from panpanzero.indicadores import Indicador, TipoIndicador
from panpanzero.reputacao.base import Detalhe, ManifestoReputacao, ResultadoFonte
from panpanzero.reputacao.limite import LimiteDeCota

URL_API = "https://www.virustotal.com/api/v3"

MANIFESTO = ManifestoReputacao(
    id="virustotal",
    nome="VirusTotal",
    descricao="Veredito de dezenas de motores antivírus e de reputação para o indicador.",
    url="https://www.virustotal.com/",
    termos_url="https://docs.virustotal.com/reference/public-vs-premium-api",
    tipos=frozenset(
        {
            TipoIndicador.IP,
            TipoIndicador.DOMINIO,
            TipoIndicador.URL,
            TipoIndicador.MD5,
            TipoIndicador.SHA1,
            TipoIndicador.SHA256,
        }
    ),
    uso_publico=False,
    requer_chave=True,
    verificado_em=date(2026, 12, 21),
)

# Limites da API pública: 4 por minuto e 500 por dia.
LIMITE = LimiteDeCota(por_minuto=4, por_dia=500)

# Interpretação do Pan-Pan Zero, não do VirusTotal: a partir de quantos motores
# marcando "malicious" o indicador é tratado como malicioso.
MOTORES_PARA_MALICIOSO = 3


def id_da_url(url: str) -> str:
    """Identificador de URL da API v3: base64 URL-safe da URL, sem o '=' do fim."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _endereco(indicador: Indicador) -> str:
    if indicador.tipo == TipoIndicador.IP:
        return f"{URL_API}/ip_addresses/{indicador.valor}"
    if indicador.tipo == TipoIndicador.DOMINIO:
        return f"{URL_API}/domains/{indicador.valor}"
    if indicador.tipo == TipoIndicador.URL:
        return f"{URL_API}/urls/{id_da_url(indicador.valor)}"
    return f"{URL_API}/files/{indicador.valor}"


def _link(indicador: Indicador) -> str:
    """Página do VirusTotal. IP tem página própria; o resto passa pela busca do site,
    no mesmo formato de link de busca que a documentação usa (valor codificado duas vezes)."""
    if indicador.tipo == TipoIndicador.IP:
        return f"https://www.virustotal.com/gui/ip-address/{indicador.valor}"
    busca = quote(quote(indicador.valor, safe=""), safe="")
    return f"https://www.virustotal.com/gui/search/{busca}"


def _inteiro(valor: Any) -> int:
    return valor if isinstance(valor, int) and not isinstance(valor, bool) else 0


def _texto(valor: Any) -> str | None:
    return valor if isinstance(valor, str) and valor else None


class VirusTotal:
    manifesto = MANIFESTO

    def configurado(self) -> bool:
        return get_settings().virustotal_chave is not None

    def consultar(self, indicador: Indicador, cliente: httpx2.Client) -> ResultadoFonte:
        agora = datetime.now(UTC)
        base: dict[str, Any] = {
            "fonte_id": MANIFESTO.id,
            "fonte_nome": MANIFESTO.nome,
            "consultado_em": agora,
        }
        chave = get_settings().virustotal_chave
        if chave is None:
            return ResultadoFonte(**base, avaliacao="erro", resumo="Chave não configurada.")
        if motivo := LIMITE.reservar():
            return ResultadoFonte(**base, avaliacao="erro", resumo=motivo)
        try:
            resposta = cliente.get(
                _endereco(indicador),
                headers={"x-apikey": chave.get_secret_value(), "accept": "application/json"},
                timeout=20,
            )
        except httpx2.HTTPError:
            return ResultadoFonte(**base, avaliacao="erro", resumo="A fonte não respondeu.")
        if resposta.status_code == 404:
            return ResultadoFonte(
                **base,
                avaliacao="sem_registro",
                resumo="O VirusTotal não tem análise deste indicador. Nada foi enviado a ele.",
            )
        if resposta.status_code == 401:
            return ResultadoFonte(
                **base, avaliacao="erro", resumo="O VirusTotal recusou a chave configurada."
            )
        if resposta.status_code == 429:
            return ResultadoFonte(
                **base,
                avaliacao="erro",
                resumo="A cota do VirusTotal acabou (4 por minuto, 500 por dia).",
            )
        if resposta.status_code != 200:
            return ResultadoFonte(
                **base,
                avaliacao="erro",
                resumo=f"A fonte respondeu com erro {resposta.status_code}.",
            )
        try:
            objeto = resposta.json()["data"]
            atributos = objeto["attributes"]
            if not isinstance(atributos, dict):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return ResultadoFonte(**base, avaliacao="erro", resumo="Resposta inválida da fonte.")

        estatisticas = atributos.get("last_analysis_stats")
        estatisticas = estatisticas if isinstance(estatisticas, dict) else {}
        maliciosos = _inteiro(estatisticas.get("malicious"))
        suspeitos = _inteiro(estatisticas.get("suspicious"))
        total = sum(_inteiro(v) for v in estatisticas.values())
        reputacao = _inteiro(atributos.get("reputation"))
        data_analise = atributos.get("last_analysis_date")
        quando = (
            datetime.fromtimestamp(data_analise, UTC)
            if isinstance(data_analise, int) and not isinstance(data_analise, bool)
            else None
        )

        detalhes = [
            Detalhe(
                rotulo="Motores",
                valor=f"{maliciosos} malicioso(s), {suspeitos} suspeito(s), de {total}",
            )
        ]
        if quando:
            detalhes.append(Detalhe(rotulo="Última análise", valor=quando.strftime("%d/%m/%Y")))
        detalhes.append(Detalhe(rotulo="Reputação da comunidade", valor=str(reputacao)))
        extras = {
            "Nome": _texto(atributos.get("meaningful_name")),
            "Tipo de arquivo": _texto(atributos.get("type_description")),
            "Dono da rede (AS)": _texto(atributos.get("as_owner")),
            "País": _texto(atributos.get("country")),
            "Destino final": _texto(atributos.get("last_final_url")),
        }
        detalhes += [Detalhe(rotulo=r, valor=v[:300]) for r, v in extras.items() if v]

        if maliciosos >= MOTORES_PARA_MALICIOSO:
            avaliacao = "malicioso"
            resumo = f"{maliciosos} de {total} motores classificam como malicioso."
        elif maliciosos or suspeitos:
            avaliacao = "suspeito"
            resumo = (
                f"{maliciosos} motor(es) marcam como malicioso e {suspeitos} como suspeito, "
                f"de {total}. Poucas detecções podem ser falso positivo."
            )
        else:
            avaliacao = "sem_sinais"
            resumo = f"Nenhum dos {total} motores marcou como malicioso ou suspeito."
        return ResultadoFonte(
            **base,
            avaliacao=avaliacao,
            resumo=resumo,
            detalhes=detalhes,
            dados={
                "estatisticas": {k: _inteiro(v) for k, v in estatisticas.items()},
                "reputacao": reputacao,
                "ultima_analise": quando.isoformat() if quando else None,
            },
            link=_link(indicador),
        )

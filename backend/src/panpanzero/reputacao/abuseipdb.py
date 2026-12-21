"""AbuseIPDB (API v2, plano gratuito): denúncias de abuso feitas pela comunidade contra um IP.

Uso só pessoal: o plano gratuito é para projetos pessoais não comerciais, e os termos
proíbem republicar os dados. Por isso a fonte só aparece no modo pessoal, para o dono
da instalação, com a chave dele (ADR 0010).
"""

from datetime import UTC, date, datetime
from typing import Any

import httpx2

from panpanzero.config import get_settings
from panpanzero.indicadores import Indicador, TipoIndicador
from panpanzero.reputacao.base import Detalhe, ManifestoReputacao, ResultadoFonte
from panpanzero.reputacao.limite import LimiteDeCota

URL_API = "https://api.abuseipdb.com/api/v2/check"
DIAS = 90

MANIFESTO = ManifestoReputacao(
    id="abuseipdb",
    nome="AbuseIPDB",
    descricao="Denúncias de abuso (varreduras, força bruta, spam) feitas contra um IP.",
    url="https://www.abuseipdb.com/",
    termos_url="https://www.abuseipdb.com/legal",
    tipos=frozenset({TipoIndicador.IP}),
    uso_publico=False,
    requer_chave=True,
    verificado_em=date(2026, 12, 21),
)

# Plano gratuito: 1.000 consultas CHECK por dia.
LIMITE = LimiteDeCota(por_minuto=None, por_dia=1000)

# Interpretação do Pan-Pan Zero sobre o abuseConfidenceScore (0 a 100).
CONFIANCA_MALICIOSO = 75
CONFIANCA_SUSPEITO = 25


def _inteiro(valor: Any) -> int:
    return valor if isinstance(valor, int) and not isinstance(valor, bool) else 0


def _texto(valor: Any) -> str | None:
    return valor if isinstance(valor, str) and valor else None


class AbuseIpdb:
    manifesto = MANIFESTO

    def configurado(self) -> bool:
        return get_settings().abuseipdb_chave is not None

    def consultar(self, indicador: Indicador, cliente: httpx2.Client) -> ResultadoFonte:
        agora = datetime.now(UTC)
        base: dict[str, Any] = {
            "fonte_id": MANIFESTO.id,
            "fonte_nome": MANIFESTO.nome,
            "consultado_em": agora,
            "link": f"https://www.abuseipdb.com/check/{indicador.valor}",
        }
        chave = get_settings().abuseipdb_chave
        if chave is None:
            return ResultadoFonte(**base, avaliacao="erro", resumo="Chave não configurada.")
        if motivo := LIMITE.reservar():
            return ResultadoFonte(**base, avaliacao="erro", resumo=motivo)
        try:
            resposta = cliente.get(
                URL_API,
                params={"ipAddress": indicador.valor, "maxAgeInDays": DIAS},
                headers={"Key": chave.get_secret_value(), "Accept": "application/json"},
                timeout=20,
            )
        except httpx2.HTTPError:
            return ResultadoFonte(**base, avaliacao="erro", resumo="A fonte não respondeu.")
        if resposta.status_code == 401:
            return ResultadoFonte(
                **base, avaliacao="erro", resumo="O AbuseIPDB recusou a chave configurada."
            )
        if resposta.status_code == 429:
            return ResultadoFonte(
                **base,
                avaliacao="erro",
                resumo="A cota diária do AbuseIPDB acabou (zera à meia-noite UTC).",
            )
        if resposta.status_code != 200:
            return ResultadoFonte(
                **base,
                avaliacao="erro",
                resumo=f"A fonte respondeu com erro {resposta.status_code}.",
            )
        try:
            dados = resposta.json()["data"]
            if not isinstance(dados, dict):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return ResultadoFonte(**base, avaliacao="erro", resumo="Resposta inválida da fonte.")

        confianca = _inteiro(dados.get("abuseConfidenceScore"))
        denuncias = _inteiro(dados.get("totalReports"))
        denunciantes = _inteiro(dados.get("numDistinctUsers"))
        tor = dados.get("isTor") is True
        ultima = _texto(dados.get("lastReportedAt"))

        detalhes = [
            Detalhe(rotulo="Confiança de abuso", valor=f"{confianca}%"),
            Detalhe(
                rotulo=f"Denúncias em {DIAS} dias",
                valor=f"{denuncias}, de {denunciantes} usuário(s) diferente(s)",
            ),
        ]
        if ultima:
            ano, mes, dia = ultima[:10].split("-") if len(ultima) >= 10 else ("", "", "")
            if ano and mes and dia:
                detalhes.append(Detalhe(rotulo="Última denúncia", valor=f"{dia}/{mes}/{ano}"))
        extras = {
            "Provedor": _texto(dados.get("isp")),
            "Tipo de uso": _texto(dados.get("usageType")),
            "Domínio": _texto(dados.get("domain")),
            "País": _texto(dados.get("countryCode")),
        }
        detalhes += [Detalhe(rotulo=r, valor=v[:200]) for r, v in extras.items() if v]

        sinais = []
        if confianca >= CONFIANCA_MALICIOSO:
            avaliacao = "malicioso"
            resumo = f"Confiança de abuso de {confianca}% com {denuncias} denúncia(s) recentes."
        elif confianca >= CONFIANCA_SUSPEITO:
            avaliacao = "suspeito"
            resumo = f"Confiança de abuso de {confianca}%: há denúncias, mas não conclusivas."
        elif denuncias:
            avaliacao = "sem_sinais"
            resumo = f"{denuncias} denúncia(s) em {DIAS} dias, com confiança baixa ({confianca}%)."
        else:
            avaliacao = "sem_registro"
            resumo = f"Nenhuma denúncia contra este IP nos últimos {DIAS} dias."
        if tor:
            sinais.append("O IP é um nó de saída da rede Tor.")
        return ResultadoFonte(
            **base,
            avaliacao=avaliacao,
            resumo=resumo,
            sinais=sinais,
            detalhes=detalhes,
            dados={
                "confianca": confianca,
                "denuncias": denuncias,
                "denunciantes": denunciantes,
                "tor": tor,
            },
        )

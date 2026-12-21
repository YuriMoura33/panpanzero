"""Shodan InternetDB: portas abertas, CVEs e tags de um IP. Gratuita para uso não comercial."""

from datetime import UTC, date, datetime

import httpx2

from panpanzero.indicadores import Indicador, TipoIndicador
from panpanzero.reputacao.base import ManifestoReputacao, ResultadoFonte

URL_API = "https://internetdb.shodan.io/{ip}"

MANIFESTO = ManifestoReputacao(
    id="shodan-internetdb",
    nome="Shodan InternetDB",
    descricao="Portas abertas, vulnerabilidades (CVE) e tags observadas pelo Shodan em um IP.",
    url="https://internetdb.shodan.io/",
    termos_url="https://internetdb.shodan.io/",
    tipos=frozenset({TipoIndicador.IP}),
    uso_publico=True,
    requer_chave=False,
    verificado_em=date(2026, 12, 19),
)

# Tags do Shodan que indicam atividade maliciosa ou comprometimento.
# A interpretação é do Pan-Pan Zero, não do Shodan.
TAGS_DE_RISCO = {
    "c2": "servidor de comando e controle (C2)",
    "malware": "associado a malware",
    "compromised": "possivelmente comprometido",
    "doublepulsar": "sinais do implante DoublePulsar",
}


class InternetDb:
    manifesto = MANIFESTO

    def configurado(self) -> bool:
        return True

    def consultar(self, indicador: Indicador, cliente: httpx2.Client) -> ResultadoFonte:
        agora = datetime.now(UTC)
        base = {
            "fonte_id": MANIFESTO.id,
            "fonte_nome": MANIFESTO.nome,
            "consultado_em": agora,
            "link": f"https://www.shodan.io/host/{indicador.valor}",
        }
        try:
            resposta = cliente.get(URL_API.format(ip=indicador.valor), timeout=15)
        except httpx2.HTTPError:
            return ResultadoFonte(**base, avaliacao="erro", resumo="A fonte não respondeu.")
        if resposta.status_code == 404:
            return ResultadoFonte(
                **base,
                avaliacao="sem_registro",
                resumo="O Shodan não tem informações sobre este IP.",
            )
        if resposta.status_code != 200:
            return ResultadoFonte(
                **base,
                avaliacao="erro",
                resumo=f"A fonte respondeu com erro {resposta.status_code}.",
            )
        try:
            corpo = resposta.json()
        except ValueError:
            return ResultadoFonte(**base, avaliacao="erro", resumo="Resposta inválida da fonte.")

        portas = sorted(p for p in corpo.get("ports", []) if isinstance(p, int))
        vulns = sorted(v for v in corpo.get("vulns", []) if isinstance(v, str))
        tags = sorted(t for t in corpo.get("tags", []) if isinstance(t, str))
        dados = {
            "portas": portas,
            "vulns": vulns,
            "tags": tags,
            "hostnames": [h for h in corpo.get("hostnames", []) if isinstance(h, str)][:20],
            "cpes": [c for c in corpo.get("cpes", []) if isinstance(c, str)][:20],
        }
        sinais = [f"Shodan: {TAGS_DE_RISCO[t]}" for t in tags if t in TAGS_DE_RISCO]
        if sinais:
            avaliacao, resumo = "suspeito", "O Shodan marcou este IP com tags de risco."
        elif vulns:
            avaliacao = "exposicao"
            resumo = (
                f"{len(portas)} porta(s) aberta(s) e {len(vulns)} vulnerabilidade(s) conhecida(s)."
            )
        else:
            avaliacao = "sem_sinais"
            resumo = f"{len(portas)} porta(s) aberta(s), sem vulnerabilidades nem tags de risco."
        return ResultadoFonte(
            **base, avaliacao=avaliacao, resumo=resumo, sinais=sinais, dados=dados
        )

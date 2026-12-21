"""Registro dos plugins de reputação (consultas sob demanda, diferente das coletas em fontes/)."""

from panpanzero.reputacao.abuseipdb import AbuseIpdb
from panpanzero.reputacao.base import Detalhe, ManifestoReputacao, PluginReputacao, ResultadoFonte
from panpanzero.reputacao.internetdb import InternetDb
from panpanzero.reputacao.virustotal import VirusTotal

PLUGINS: dict[str, PluginReputacao] = {
    p.manifesto.id: p for p in (InternetDb(), VirusTotal(), AbuseIpdb())
}

__all__ = ["PLUGINS", "Detalhe", "ManifestoReputacao", "PluginReputacao", "ResultadoFonte"]

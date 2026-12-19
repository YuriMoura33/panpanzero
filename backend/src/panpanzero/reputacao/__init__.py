"""Registro dos plugins de reputação (consultas sob demanda, diferente das coletas em fontes/)."""

from panpanzero.reputacao.base import ManifestoReputacao, PluginReputacao, ResultadoFonte
from panpanzero.reputacao.internetdb import InternetDb

PLUGINS: dict[str, PluginReputacao] = {p.manifesto.id: p for p in (InternetDb(),)}

__all__ = ["PLUGINS", "ManifestoReputacao", "PluginReputacao", "ResultadoFonte"]

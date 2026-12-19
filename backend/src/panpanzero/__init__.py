"""Pan-Pan Zero: plataforma aberta de inteligência de ameaças para apoio à decisão."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("panpanzero")
except PackageNotFoundError:  # pragma: no cover - executando sem instalar o pacote
    __version__ = "0.0.0"

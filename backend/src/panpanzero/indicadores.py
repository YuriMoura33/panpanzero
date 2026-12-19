"""Identifica o tipo de um indicador (IOC) digitado pela pessoa: IP, domínio, URL ou hash."""

import ipaddress
import re
from enum import StrEnum
from urllib.parse import urlsplit

from pydantic import BaseModel

_MAX_TAMANHO = 2048
_HASHES = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_DOMINIO = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
)


class TipoIndicador(StrEnum):
    IP = "ip"
    DOMINIO = "dominio"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class Indicador(BaseModel):
    tipo: TipoIndicador
    valor: str


class IndicadorInvalidoError(ValueError):
    """O texto não é um indicador que saibamos consultar."""


def rearmar(texto: str) -> str:
    """Desfaz a "desarmação" comum em relatórios: hxxps://exemplo[.]com -> https://exemplo.com."""
    texto = texto.strip().strip("<>\"'")
    texto = re.sub(r"^hxxp", "http", texto, flags=re.IGNORECASE)
    for antes, depois in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[at]", "@")):
        texto = texto.replace(antes, depois)
    return texto


def _ip_publico(texto: str) -> str | None:
    try:
        ip = ipaddress.ip_address(texto.strip("[]"))
    except ValueError:
        return None
    if not ip.is_global:
        raise IndicadorInvalidoError(
            f"{ip} é um endereço privado ou reservado: não existe reputação pública para ele."
        )
    return str(ip)


def identificar(texto: str) -> Indicador:
    if not texto or not texto.strip():
        raise IndicadorInvalidoError("Informe um IP, domínio, URL ou hash.")
    if len(texto) > _MAX_TAMANHO:
        raise IndicadorInvalidoError("O texto é longo demais para ser um indicador.")
    valor = rearmar(texto)

    if _HEX.match(valor) and len(valor) in _HASHES:
        return Indicador(tipo=TipoIndicador(_HASHES[len(valor)]), valor=valor.lower())

    if ip := _ip_publico(valor):
        return Indicador(tipo=TipoIndicador.IP, valor=ip)

    if re.match(r"^https?://", valor, re.IGNORECASE):
        try:
            host = urlsplit(valor).hostname
        except ValueError as erro:
            raise IndicadorInvalidoError("A URL não é válida.") from erro
        if not host:
            raise IndicadorInvalidoError("A URL não tem um endereço de site.")
        return Indicador(tipo=TipoIndicador.URL, valor=valor)

    dominio = valor.lower().rstrip(".")
    if _DOMINIO.match(dominio):
        return Indicador(tipo=TipoIndicador.DOMINIO, valor=dominio)

    raise IndicadorInvalidoError(
        "Não reconhecemos o formato. Use um IP, um domínio (exemplo.com), uma URL "
        "começando com http:// ou https://, ou um hash MD5, SHA-1 ou SHA-256."
    )

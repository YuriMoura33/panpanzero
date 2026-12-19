"""Análise estática de e-mails suspeitos (.eml). Veja docs/adr/0005-analise-de-email.md.

Privacidade: a mensagem é analisada em memória e descartada; nada é gravado.
Segurança: o HTML do e-mail nunca é devolvido e os anexos não são abertos.
"""

import hashlib
import ipaddress
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from enum import StrEnum
from html.parser import HTMLParser
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel

LIMITE_BYTES = 10 * 1024 * 1024
_MAX_LINKS = 200


class Severidade(StrEnum):
    ALTA = "alta"
    MEDIA = "media"
    BAIXA = "baixa"
    INFO = "info"


_PESO = {Severidade.ALTA: 40, Severidade.MEDIA: 15, Severidade.BAIXA: 5, Severidade.INFO: 0}


class Sinal(BaseModel):
    codigo: str
    severidade: Severidade
    titulo: str
    detalhe: str


class Autenticacao(BaseModel):
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    servidor: str | None = None


class Salto(BaseModel):
    de: str | None
    por: str | None
    ip: str | None
    data: str | None


class Link(BaseModel):
    url_desarmada: str
    dominio: str | None
    texto: str | None


class Anexo(BaseModel):
    nome: str | None
    tipo: str
    tamanho: int
    sha256: str


class Veredito(BaseModel):
    classificacao: Literal["provavelmente_malicioso", "suspeito", "sem_sinais_fortes"]
    pontuacao: int
    resumo: str


class ResultadoAnalise(BaseModel):
    veredito: Veredito
    sinais: list[Sinal]
    assunto: str | None
    remetente: str | None
    remetente_nome: str | None
    responder_para: str | None
    caminho_retorno: str | None
    destinatarios: list[str]
    data: str | None
    message_id: str | None
    autenticacao: Autenticacao
    caminho: list[Salto]
    links: list[Link]
    anexos: list[Anexo]
    dominios: list[str]
    ips: list[str]
    limitacoes: list[str]


class EmailInvalidoError(ValueError):
    """O arquivo não parece um e-mail no formato .eml."""


# ---------------------------------------------------------------- utilidades

_SEGUNDO_NIVEL = {"com", "net", "org", "gov", "edu", "co", "ac", "mil", "adv", "art", "blog"}
_EXT_PERIGOSAS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta",
    "msi", "msp", "lnk", "ps1", "jar", "dll", "cpl", "reg", "iso", "img", "vhd", "vhdx",
    "one", "html", "htm", "svg", "docm", "xlsm", "pptm", "xlam", "dotm",
}  # fmt: skip
_EXT_COMPACTADAS = {"zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj"}
# Extensões que um golpista finge ter no meio do nome: "fatura.pdf.exe".
_EXT_ISCA = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "odt", "csv",
    "jpg", "jpeg", "png", "gif", "mp3", "mp4", "wav",
}  # fmt: skip
_URL = re.compile(r"https?://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_DOMINIO_NO_TEXTO = re.compile(
    r"^\s*(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?\s*$", re.IGNORECASE
)
_IP_RECEIVED = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]")
_REDES_INTERNAS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
]


def dominio_base(dominio: str | None) -> str | None:
    """Domínio registrável aproximado, sem a Public Suffix List.

    Exemplo: mail.banco.com.br -> banco.com.br.
    """
    if not dominio:
        return None
    partes = dominio.lower().strip(".").split(".")
    if len(partes) >= 3 and len(partes[-1]) == 2 and partes[-2] in _SEGUNDO_NIVEL:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:])


def _dominio_do_email(endereco: str | None) -> str | None:
    if not endereco or "@" not in endereco:
        return None
    return endereco.rsplit("@", 1)[1].strip(" >").lower() or None


def desarmar(url: str) -> str:
    """Torna a URL não clicável: hxxps://exemplo[.]com/caminho."""
    url = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    partes = url.split("/", 3)
    if len(partes) >= 3:
        partes[2] = partes[2].replace(".", "[.]")
    return "/".join(partes)


def _host(url: str) -> str | None:
    try:
        return (urlsplit(url).hostname or "").lower() or None
    except ValueError:
        return None


def _e_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _ip_interno(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or any(ip in rede for rede in _REDES_INTERNAS)
    )


class _LeitorHtml(HTMLParser):
    """Extrai links (destino e texto visível) e detecta formulários. Não executa nada."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.tem_formulario = False
        self._href: str | None = None
        self._texto: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "form":
            self.tem_formulario = True
        elif tag == "a":
            self._href = dict(attrs).get("href")
            self._texto = []

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._texto.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._texto).split())))
            self._href = None


# ---------------------------------------------------------------- extração


def _conteudo_texto(parte: EmailMessage) -> str:
    try:
        conteudo = parte.get_content()
    except (LookupError, ValueError, AssertionError):
        bruto = parte.get_payload(decode=True)
        conteudo = bruto.decode("utf-8", "replace") if isinstance(bruto, bytes) else ""
    return conteudo if isinstance(conteudo, str) else ""


def _autenticacao(msg: EmailMessage) -> Autenticacao:
    # O primeiro Authentication-Results (o mais acima) foi gravado pelo servidor que
    # recebeu a mensagem por último. Os de baixo podem ter sido forjados pelo remetente.
    cabecalhos = msg.get_all("Authentication-Results") or []
    auth = Autenticacao()
    if cabecalhos:
        primeiro = str(cabecalhos[0])
        auth.servidor = primeiro.split(";", 1)[0].strip() or None
        for mecanismo in ("spf", "dkim", "dmarc"):
            achado = re.search(rf"\b{mecanismo}\s*=\s*([a-z]+)", primeiro, re.IGNORECASE)
            if achado:
                setattr(auth, mecanismo, achado.group(1).lower())
    if auth.spf is None and (received_spf := msg.get("Received-SPF")):
        auth.spf = str(received_spf).split(None, 1)[0].lower()
    return auth


def _ip_do_salto(candidatos: list[str]) -> str | None:
    """Prefere o IP público: em "from [10.0.0.5] (unknown [203.0.113.77])" vale o segundo."""
    validos = []
    for candidato in candidatos:
        try:
            validos.append(ipaddress.ip_address(candidato))
        except ValueError:
            continue
    publicos = [ip for ip in validos if not _ip_interno(ip)]
    escolhido = (publicos or validos or [None])[0]
    return str(escolhido) if escolhido else None


def _caminho(msg: EmailMessage) -> list[Salto]:
    saltos = []
    for valor in reversed(msg.get_all("Received") or []):  # do primeiro ao último servidor
        texto = " ".join(str(valor).split())
        corpo, _, data = texto.rpartition(";")
        de = re.search(r"\bfrom\s+(\S+)", corpo, re.IGNORECASE)
        por = re.search(r"\bby\s+(\S+)", corpo, re.IGNORECASE)
        saltos.append(
            Salto(
                de=de.group(1) if de else None,
                por=por.group(1) if por else None,
                ip=_ip_do_salto(_IP_RECEIVED.findall(corpo)),
                data=data.strip() or None,
            )
        )
    return saltos


def _minuscula_inicial(texto: str) -> str:
    """ "Link disfarçado" vira "link disfarçado"; "DMARC falhou" fica igual."""
    if len(texto) > 1 and texto[1].islower():
        return texto[0].lower() + texto[1:]
    return texto


def analisar(dados: bytes) -> ResultadoAnalise:
    if not dados.strip():
        raise EmailInvalidoError("arquivo vazio")
    msg = BytesParser(policy=policy.default).parsebytes(dados)
    if not isinstance(msg, EmailMessage) or not (msg.get("From") or msg.get("Received")):
        raise EmailInvalidoError("o arquivo não tem cabeçalhos de e-mail (From ou Received)")

    sinais: list[Sinal] = []
    limitacoes: list[str] = []

    def sinal(codigo: str, severidade: Severidade, titulo: str, detalhe: str) -> None:
        sinais.append(Sinal(codigo=codigo, severidade=severidade, titulo=titulo, detalhe=detalhe))

    nome, remetente = parseaddr(str(msg.get("From", "")))
    remetente = remetente.lower() or None
    _, responder = parseaddr(str(msg.get("Reply-To", "")))
    _, retorno = parseaddr(str(msg.get("Return-Path", "")))
    dom_remetente = _dominio_do_email(remetente)

    # Autenticação ------------------------------------------------------------
    auth = _autenticacao(msg)
    if auth.servidor is None and auth.spf is None:
        limitacoes.append(
            "O arquivo não traz os resultados de autenticação (SPF, DKIM e DMARC) gravados "
            "pelo servidor de e-mail. Exporte a mensagem original, com todos os cabeçalhos."
        )
    if auth.dmarc == "fail":
        sinal(
            "dmarc_falhou",
            Severidade.ALTA,
            "DMARC falhou",
            f"O domínio {dom_remetente or 'do remetente'} não autoriza este envio. "
            "É o sinal clássico de remetente falsificado.",
        )
    if auth.spf in {"fail", "permerror"}:
        sinal(
            "spf_falhou",
            Severidade.MEDIA,
            "SPF falhou",
            "O servidor que enviou a mensagem não está autorizado pelo domínio do remetente.",
        )
    elif auth.spf == "softfail":
        sinal(
            "spf_softfail",
            Severidade.BAIXA,
            "SPF com falha leve (softfail)",
            "O domínio não reconhece o servidor de envio, mas pediu tolerância.",
        )
    if auth.dkim in {"fail", "permerror"}:
        sinal(
            "dkim_falhou",
            Severidade.MEDIA,
            "Assinatura DKIM inválida",
            "A assinatura digital não confere: a mensagem pode ter sido alterada no caminho.",
        )
    elif auth.dkim == "none" and auth.servidor:
        sinal(
            "dkim_ausente",
            Severidade.BAIXA,
            "Mensagem sem assinatura DKIM",
            "Remetentes legítimos de grande porte quase sempre assinam as mensagens.",
        )

    # Remetente ---------------------------------------------------------------
    falso = _EMAIL.search(nome) if nome else None
    if falso and dom_remetente and dominio_base(falso.group(1)) != dominio_base(dom_remetente):
        sinal(
            "nome_imita_endereco",
            Severidade.ALTA,
            "Nome de exibição imita outro endereço",
            f'O nome mostra "{falso.group(0)}", mas o e-mail veio de {remetente}.',
        )
    dom_resposta = _dominio_do_email(responder)
    if dom_resposta and dom_remetente and dominio_base(dom_resposta) != dominio_base(dom_remetente):
        sinal(
            "responder_para_divergente",
            Severidade.MEDIA,
            "Respostas vão para outro domínio",
            f"Quem responder escreve para {responder.lower()}, não para {remetente}.",
        )
    dom_retorno = _dominio_do_email(retorno)
    if dom_retorno and dom_remetente and dominio_base(dom_retorno) != dominio_base(dom_remetente):
        sinal(
            "retorno_divergente",
            Severidade.INFO,
            "Endereço de retorno de outro domínio",
            f"O Return-Path é {retorno.lower()}. É comum em plataformas de envio em massa, "
            "mas vale conferir junto com os outros sinais.",
        )
    if dom_remetente and "xn--" in dom_remetente:
        sinal(
            "remetente_punycode",
            Severidade.MEDIA,
            "Domínio do remetente em punycode",
            f"{dom_remetente} usa caracteres internacionais, técnica usada para imitar "
            "domínios conhecidos.",
        )

    # Corpo: links e formulários ------------------------------------------------
    pares: list[tuple[str, str | None]] = []
    tem_formulario = False
    anexos: list[Anexo] = []
    for parte in msg.walk():
        if parte.is_multipart():
            continue
        nome_arquivo = parte.get_filename()
        if parte.get_content_disposition() == "attachment" or nome_arquivo:
            bruto = parte.get_payload(decode=True)
            conteudo = bruto if isinstance(bruto, bytes) else parte.as_bytes()
            anexos.append(
                Anexo(
                    nome=nome_arquivo,
                    tipo=parte.get_content_type(),
                    tamanho=len(conteudo),
                    sha256=hashlib.sha256(conteudo).hexdigest(),
                )
            )
            continue
        tipo = parte.get_content_type()
        if tipo == "text/html":
            leitor = _LeitorHtml()
            leitor.feed(_conteudo_texto(parte))
            tem_formulario = tem_formulario or leitor.tem_formulario
            pares.extend((href, texto or None) for href, texto in leitor.links)
        elif tipo == "text/plain":
            pares.extend((url, None) for url in _URL.findall(_conteudo_texto(parte)))

    # Um mesmo link costuma vir nas versões texto e HTML: guarda um só, de preferência com texto.
    por_url: dict[str, Link] = {}
    divergentes: list[str] = []
    for url, texto in pares:
        if not url.lower().startswith(("http://", "https://")):
            continue
        host = _host(url)
        anterior = por_url.get(url)
        if anterior is None or (texto and not anterior.texto):
            por_url[url] = Link(url_desarmada=desarmar(url), dominio=host, texto=texto)
        mostrado = _DOMINIO_NO_TEXTO.match(texto) if texto and host else None
        if mostrado and dominio_base(mostrado.group(1)) != dominio_base(host):
            aviso = f'"{texto}" leva a {desarmar(url)}'
            if aviso not in divergentes:
                divergentes.append(aviso)
    links = list(por_url.values())
    if len(links) > _MAX_LINKS:
        limitacoes.append(
            f"O e-mail tem {len(links)} links; só os {_MAX_LINKS} primeiros aparecem."
        )
        links = links[:_MAX_LINKS]

    if divergentes:
        sinal(
            "link_disfarcado",
            Severidade.ALTA,
            "Link disfarçado",
            "O texto do link mostra um endereço, mas o destino é outro: "
            + "; ".join(divergentes[:3]),
        )
    hosts = {link.dominio for link in links if link.dominio}
    if hosts_ip := sorted(h for h in hosts if _e_ip(h)):
        sinal(
            "link_para_ip",
            Severidade.MEDIA,
            "Link aponta direto para um endereço IP",
            f"Serviços legítimos usam nomes de domínio, não IPs: {', '.join(hosts_ip[:3])}.",
        )
    if punycode := sorted(h for h in hosts if "xn--" in h):
        sinal(
            "link_punycode",
            Severidade.MEDIA,
            "Link para domínio em punycode",
            "Domínios com caracteres internacionais podem imitar marcas: "
            f"{', '.join(punycode[:3])}.",
        )
    if tem_formulario:
        sinal(
            "formulario",
            Severidade.MEDIA,
            "O e-mail contém um formulário",
            "Formulários dentro de e-mails são usados para capturar senhas e dados.",
        )

    # Anexos --------------------------------------------------------------------
    for anexo in anexos:
        nome_anexo = (anexo.nome or "").lower()
        extensoes = nome_anexo.split(".")[1:]
        ultima = extensoes[-1] if extensoes else ""
        if ultima in _EXT_PERIGOSAS:
            sinal(
                "anexo_perigoso",
                Severidade.ALTA,
                "Anexo de tipo perigoso",
                f"{anexo.nome}: arquivos .{ultima} podem executar código ou imitar "
                "páginas de login ao serem abertos.",
            )
        elif ultima in _EXT_COMPACTADAS:
            sinal(
                "anexo_compactado",
                Severidade.MEDIA,
                "Anexo compactado",
                f"{anexo.nome}: arquivos compactados escondem o conteúdo dos filtros de e-mail.",
            )
        if (
            len(extensoes) >= 2
            and extensoes[-2] in _EXT_ISCA
            and ultima in _EXT_PERIGOSAS | _EXT_COMPACTADAS
        ):
            sinal(
                "extensao_dupla",
                Severidade.ALTA,
                "Anexo com extensão dupla",
                f"{anexo.nome} tenta parecer um .{extensoes[-2]}, mas é um .{ultima}.",
            )

    # IOCs ------------------------------------------------------------------------
    caminho = _caminho(msg)
    ips: list[str] = []
    for salto in caminho:
        try:
            ip = ipaddress.ip_address(salto.ip) if salto.ip else None
        except ValueError:
            continue
        if ip and not _ip_interno(ip) and str(ip) not in ips:
            ips.append(str(ip))
    dominios = sorted(
        {d for d in (dom_remetente, dom_resposta, dom_retorno) if d}
        | {h for h in hosts if not _e_ip(h)}
    )
    if links or anexos:
        limitacoes.append(
            "Links, domínios e anexos ainda não são consultados em bases de reputação. "
            "Quando houver dúvida, confira os indicadores abaixo antes de clicar ou abrir."
        )

    sinais.sort(key=lambda s: -_PESO[s.severidade])
    pontuacao = min(100, sum(_PESO[s.severidade] for s in sinais))
    graves = [_minuscula_inicial(s.titulo) for s in sinais if s.severidade is Severidade.ALTA]
    if pontuacao >= 60:
        veredito = Veredito(
            classificacao="provavelmente_malicioso",
            pontuacao=pontuacao,
            resumo="Não clique em links, não abra anexos e não "
            "responda. Principais motivos: "
            + "; ".join(graves or [_minuscula_inicial(sinais[0].titulo)])
            + ".",
        )
    elif pontuacao >= 20:
        veredito = Veredito(
            classificacao="suspeito",
            pontuacao=pontuacao,
            resumo="Há sinais de risco: confirme com o remetente por outro canal antes de agir.",
        )
    else:
        veredito = Veredito(
            classificacao="sem_sinais_fortes",
            pontuacao=pontuacao,
            resumo="Não encontramos sinais fortes de fraude. Isso não garante que o e-mail "
            "seja seguro: desconfie de pedidos urgentes de pagamento, senha ou dados.",
        )

    destinatarios = [
        endereco.lower()
        for _, endereco in getaddresses([str(v) for v in msg.get_all("To", [])])
        if endereco
    ]
    return ResultadoAnalise(
        veredito=veredito,
        sinais=sinais,
        assunto=str(msg.get("Subject")) if msg.get("Subject") else None,
        remetente=remetente,
        remetente_nome=nome or None,
        responder_para=responder.lower() or None,
        caminho_retorno=retorno.lower() or None,
        destinatarios=destinatarios,
        data=str(msg.get("Date")) if msg.get("Date") else None,
        message_id=str(msg.get("Message-ID")) if msg.get("Message-ID") else None,
        autenticacao=auth,
        caminho=caminho,
        links=links,
        anexos=anexos,
        dominios=dominios,
        ips=ips,
        limitacoes=limitacoes,
    )

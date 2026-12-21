"""Envio de e-mail por SMTP. Funciona com o Amazon SES ou com qualquer servidor SMTP (ADR 0011).

Sem `PANPAN_SMTP_HOST`, nada é enviado e o sistema segue como antes: o dono copia os links.
O envio nunca levanta exceção para quem chama: uma falha vira `False` e um log sem o
endereço do destinatário nem o conteúdo da mensagem.
"""

import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from panpanzero.config import get_settings

logger = logging.getLogger("panpanzero.email")

# Portas em que o TLS começa antes da conversa SMTP (no SES: 465 e 2465).
# Nas outras (587, 2587, 25), o cliente pede STARTTLS, e sem ele o envio é recusado.
PORTAS_TLS_DIRETO = {465, 2465}
TIMEOUT_SEGUNDOS = 15


def configurado() -> bool:
    c = get_settings()
    return bool(c.smtp_host and c.smtp_usuario and c.smtp_senha and c.email_remetente)


def montar(
    para: str, assunto: str, texto: str, cabecalhos: dict[str, str] | None = None
) -> EmailMessage:
    c = get_settings()
    mensagem = EmailMessage()
    mensagem["From"] = c.email_remetente
    mensagem["To"] = para
    mensagem["Subject"] = assunto
    mensagem["Date"] = formatdate(localtime=False, usegmt=True)
    dominio = c.email_remetente.rsplit("@", 1)[-1].strip("> ") or "panpanzero"
    mensagem["Message-ID"] = make_msgid(domain=dominio)
    # Mensagem automática: pede que servidores não respondam com férias ou auto-resposta.
    mensagem["Auto-Submitted"] = "auto-generated"
    for nome, valor in (cabecalhos or {}).items():
        mensagem[nome] = valor
    rodape = "\n\n--\nPan-Pan Zero · mensagem automática, não responda."
    if c.email_contato:
        rodape += f"\nDúvidas: {c.email_contato}"
    mensagem.set_content(texto.strip() + rodape)
    return mensagem


def enviar(
    para: str, assunto: str, texto: str, *, cabecalhos: dict[str, str] | None = None
) -> bool:
    """Envia uma mensagem de texto simples. Devolve True se o servidor aceitou."""
    c = get_settings()
    if not (c.smtp_host and c.smtp_usuario and c.smtp_senha and c.email_remetente):
        return False
    try:
        mensagem = montar(para, assunto, texto, cabecalhos)
        contexto = ssl.create_default_context()
        if c.smtp_porta in PORTAS_TLS_DIRETO:
            servidor: smtplib.SMTP = smtplib.SMTP_SSL(
                c.smtp_host, c.smtp_porta, timeout=TIMEOUT_SEGUNDOS, context=contexto
            )
        else:
            servidor = smtplib.SMTP(c.smtp_host, c.smtp_porta, timeout=TIMEOUT_SEGUNDOS)
        with servidor:
            if c.smtp_porta not in PORTAS_TLS_DIRETO:
                servidor.starttls(context=contexto)  # sem TLS, não envia
            servidor.login(c.smtp_usuario, c.smtp_senha.get_secret_value())
            servidor.send_message(mensagem)
    except (smtplib.SMTPException, OSError, ValueError) as erro:
        logger.warning("envio de e-mail falhou: %s", type(erro).__name__)
        return False
    return True

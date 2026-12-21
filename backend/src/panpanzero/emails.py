"""Textos dos e-mails de conta. Texto simples, sem imagens nem rastreamento."""

from datetime import UTC, datetime

from panpanzero.config import get_settings
from panpanzero.email_envio import enviar

AVISOS = {
    "senha": "A senha da sua conta foi trocada.",
    "2fa": "A verificação em duas etapas foi ativada na sua conta.",
    "codigos": "Novos códigos de recuperação foram gerados. Os antigos não valem mais.",
    "ligada_google": "Uma conta do Google foi ligada à sua conta. Agora dá para entrar com ela.",
    "ligada_github": "Uma conta do GitHub foi ligada à sua conta. Agora dá para entrar com ela.",
    "desligada_google": "A conta do Google foi desligada da sua conta.",
    "desligada_github": "A conta do GitHub foi desligada da sua conta.",
    "excluida": "A sua conta foi excluída, com todos os dados pessoais dela.",
    "removida": "O dono da instalação removeu a sua conta e os dados pessoais dela.",
}


def _data(momento: datetime) -> str:
    return momento.strftime("%d/%m/%Y às %H:%M (UTC)")


def _site() -> str:
    return get_settings().site_url.rstrip("/")


def enviar_convite(email: str, caminho: str, expira_em: datetime, *, redefinicao: bool) -> bool:
    link = f"{_site()}{caminho}"
    if redefinicao:
        assunto = "Pan-Pan Zero: redefina o seu acesso"
        texto = (
            "O dono da instalação do Pan-Pan Zero gerou um link para você criar uma senha nova.\n"
            "Ao usar o link, a verificação em duas etapas da conta é desligada e você pode "
            "ativá-la de novo.\n\n"
            f"{link}\n\n"
            f"O link é de uso único e vale até {_data(expira_em)}.\n"
            "Se você não pediu isso, ignore esta mensagem e avise o dono da instalação."
        )
    else:
        assunto = "Pan-Pan Zero: você recebeu um convite"
        texto = (
            "Você foi convidado para criar uma conta no Pan-Pan Zero, uma plataforma aberta de "
            "inteligência de ameaças.\n\n"
            f"{link}\n\n"
            f"O link é de uso único e vale até {_data(expira_em)}.\n"
            "Se você não esperava este convite, ignore esta mensagem."
        )
    return enviar(email, assunto, texto)


def enviar_aviso(email: str, evento: str) -> bool:
    """Aviso de segurança da conta. Roda em segundo plano, depois da resposta."""
    descricao = AVISOS[evento]
    texto = f"{descricao}\n\nQuando: {_data(datetime.now(UTC))}."
    if evento not in {"excluida", "removida"}:
        texto += (
            "\n\nSe não foi você, troque a senha agora e avise o dono da instalação."
            f"\n\n{_site()}/conta"
        )
    return enviar(email, "Pan-Pan Zero: aviso de segurança da conta", texto)

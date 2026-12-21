"""Login com Google e GitHub (ADR 0009).

Regras:
- O cadastro continua só por convite: o provedor só serve para entrar numa conta que
  já existe e que a própria pessoa ligou em Minha conta (com senha e 2FA).
- A conta é achada pelo identificador estável do provedor (`sub` no Google, `id` no
  GitHub), nunca pelo e-mail.
- Fluxo "authorization code" com PKCE (S256) e `state` de uso único (10 minutos).
  No Google também conferimos o `nonce` e as declarações do ID token.
- O token do provedor é usado só para ler a identidade e depois descartado.
- Quem tem 2FA ativo continua precisando do código depois do provedor.
"""

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any, Literal
from urllib.parse import urlencode

import httpx2
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from panpanzero.config import get_settings
from panpanzero.contas import ContaError, agora, cifrar, decifrar, hash_token
from panpanzero.modelos import EstadoOAuth, Usuario, VinculoOAuth

NomeProvedor = Literal["google", "github"]
Finalidade = Literal["entrar", "vincular"]
ESTADO_DURACAO = timedelta(minutes=10)


@dataclass(frozen=True)
class Provedor:
    nome: NomeProvedor
    rotulo: str
    autorizar: str
    trocar_codigo: str
    escopo: str
    api: str = ""


# Endereços da documentação oficial:
# Google: accounts.google.com/.well-known/openid-configuration
# GitHub: docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
PROVEDORES: dict[str, Provedor] = {
    "google": Provedor(
        nome="google",
        rotulo="Google",
        autorizar="https://accounts.google.com/o/oauth2/v2/auth",
        trocar_codigo="https://oauth2.googleapis.com/token",
        escopo="openid email profile",
    ),
    "github": Provedor(
        nome="github",
        rotulo="GitHub",
        autorizar="https://github.com/login/oauth/authorize",
        trocar_codigo="https://github.com/login/oauth/access_token",
        # Lê o perfil público (id) e os e-mails. Nenhum acesso a repositórios.
        escopo="user:email",
        api="https://api.github.com",
    ),
}
EMISSORES_GOOGLE = {"https://accounts.google.com", "accounts.google.com"}


@dataclass(frozen=True)
class Identidade:
    sujeito: str
    email: str | None  # só e-mail verificado; serve apenas para mostrar na tela


def provedor(nome: str) -> Provedor:
    """O provedor com os endereços reais, ou os do simulador fora de produção."""
    base = PROVEDORES[nome]
    settings = get_settings()
    simulado = settings.oauth_simulado_url
    if not simulado or settings.environment == "production":
        return base
    raiz = f"{simulado.rstrip('/')}/{nome}"
    return replace(
        base,
        autorizar=f"{raiz}/authorize",
        trocar_codigo=f"{raiz}/token",
        api=f"{raiz}/api" if base.api else "",
    )


def credenciais(nome: str) -> tuple[str, str] | None:
    settings = get_settings()
    if nome == "google":
        cliente, segredo = settings.google_client_id, settings.google_client_secret
    else:
        cliente, segredo = settings.github_client_id, settings.github_client_secret
    if not cliente or segredo is None or not segredo.get_secret_value():
        return None
    return cliente, segredo.get_secret_value()


def habilitados() -> list[Provedor]:
    return [PROVEDORES[nome] for nome in PROVEDORES if credenciais(nome)]


def endereco_retorno(nome: str) -> str:
    return f"{get_settings().site_url.rstrip('/')}/entrar/oauth/{nome}/retorno"


def _b64url(dados: bytes) -> str:
    return base64.urlsafe_b64encode(dados).rstrip(b"=").decode()


def _exigir_credenciais(nome: str) -> tuple[str, str]:
    achadas = credenciais(nome)
    if achadas is None:
        raise ContaError("Este provedor de login não está configurado.", status=404)
    return achadas


def iniciar(
    sessao: Session, nome: NomeProvedor, finalidade: Finalidade, usuario: Usuario | None = None
) -> tuple[str, str]:
    """Cria o pedido e devolve (endereço do provedor, state)."""
    cliente_id, _ = _exigir_credenciais(nome)
    momento = agora()
    sessao.execute(delete(EstadoOAuth).where(EstadoOAuth.expira_em < momento))
    estado = secrets.token_urlsafe(32)
    verificador = secrets.token_urlsafe(48)  # 64 caracteres (RFC 7636: de 43 a 128)
    nonce = secrets.token_urlsafe(24)
    sessao.add(
        EstadoOAuth(
            estado_hash=hash_token(estado),
            provedor=nome,
            finalidade=finalidade,
            usuario_id=usuario.id if usuario else None,
            verificador_cifrado=cifrar(verificador),
            nonce=nonce,
            expira_em=momento + ESTADO_DURACAO,
        )
    )
    p = provedor(nome)
    parametros = {
        "client_id": cliente_id,
        "redirect_uri": endereco_retorno(nome),
        "scope": p.escopo,
        "state": estado,
        "code_challenge": _b64url(hashlib.sha256(verificador.encode()).digest()),
        "code_challenge_method": "S256",
    }
    if nome == "google":
        parametros |= {"response_type": "code", "nonce": nonce, "prompt": "select_account"}
    else:
        parametros |= {"allow_signup": "false"}
    return f"{p.autorizar}?{urlencode(parametros)}", estado


@dataclass(frozen=True)
class Conclusao:
    finalidade: Finalidade
    usuario_id: int | None
    identidade: Identidade


def concluir(
    sessao: Session, cliente: httpx2.Client, nome: NomeProvedor, estado: str, codigo: str
) -> Conclusao:
    """Troca o código pela identidade. O pedido é apagado antes, mesmo se falhar."""
    registro = sessao.get(EstadoOAuth, hash_token(estado))
    expirou = registro is None or registro.provedor != nome or registro.expira_em < agora()
    if registro is not None:
        sessao.delete(registro)
        sessao.commit()
    if expirou or registro is None:
        raise ContaError("O pedido de login expirou ou é inválido. Tente de novo.")
    verificador = decifrar(registro.verificador_cifrado)
    cliente_id, segredo = _exigir_credenciais(nome)
    p = provedor(nome)
    try:
        if nome == "google":
            identidade = _identidade_google(
                cliente, p, cliente_id, segredo, codigo, verificador, registro.nonce
            )
        else:
            identidade = _identidade_github(cliente, p, cliente_id, segredo, codigo, verificador)
    except (httpx2.HTTPError, ValueError, KeyError, TypeError) as erro:
        raise ContaError(
            f"Não foi possível confirmar sua conta no {p.rotulo}. Tente de novo.", status=502
        ) from erro
    return Conclusao(
        finalidade=registro.finalidade,  # type: ignore[arg-type]
        usuario_id=registro.usuario_id,
        identidade=identidade,
    )


def _json(resposta: httpx2.Response) -> Any:
    resposta.raise_for_status()
    return resposta.json()


def _payload_jwt(token: str) -> dict[str, Any]:
    partes = token.split(".")
    if len(partes) != 3:
        raise ValueError("ID token malformado")
    meio = partes[1] + "=" * (-len(partes[1]) % 4)
    dados = json.loads(base64.urlsafe_b64decode(meio))
    if not isinstance(dados, dict):
        raise ValueError("ID token malformado")
    return dados


def _identidade_google(
    cliente: httpx2.Client,
    p: Provedor,
    cliente_id: str,
    segredo: str,
    codigo: str,
    verificador: str,
    nonce: str,
) -> Identidade:
    resposta = _json(
        cliente.post(
            p.trocar_codigo,
            data={
                "code": codigo,
                "client_id": cliente_id,
                "client_secret": segredo,
                "redirect_uri": endereco_retorno("google"),
                "grant_type": "authorization_code",
                "code_verifier": verificador,
            },
            headers={"Accept": "application/json"},
        )
    )
    # O ID token chega direto do Google, por HTTPS e com o nosso client secret. Nesse
    # caso a documentação do Google dispensa conferir a assinatura; as declarações,
    # conferimos mesmo assim.
    claims = _payload_jwt(resposta["id_token"])
    if claims.get("iss") not in EMISSORES_GOOGLE:
        raise ValueError("emissor inesperado")
    aud = claims.get("aud")
    if aud != cliente_id and not (isinstance(aud, list) and cliente_id in aud):
        raise ValueError("audiência inesperada")
    if float(claims["exp"]) < agora().timestamp():
        raise ValueError("ID token expirado")
    if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise ValueError("nonce não confere")
    sujeito = str(claims["sub"])
    verificado = claims.get("email_verified") in (True, "true")
    email = str(claims["email"]) if verificado and claims.get("email") else None
    return Identidade(sujeito=sujeito, email=email)


def _identidade_github(
    cliente: httpx2.Client,
    p: Provedor,
    cliente_id: str,
    segredo: str,
    codigo: str,
    verificador: str,
) -> Identidade:
    resposta = _json(
        cliente.post(
            p.trocar_codigo,
            data={
                "client_id": cliente_id,
                "client_secret": segredo,
                "code": codigo,
                "redirect_uri": endereco_retorno("github"),
                "code_verifier": verificador,
            },
            headers={"Accept": "application/json"},
        )
    )
    if "error" in resposta:
        raise ValueError(str(resposta["error"]))
    cabecalhos = {
        "Authorization": f"Bearer {resposta['access_token']}",
        "Accept": "application/vnd.github+json",
    }
    perfil = _json(cliente.get(f"{p.api}/user", headers=cabecalhos))
    emails = _json(cliente.get(f"{p.api}/user/emails", headers=cabecalhos))
    principal = next(
        (e["email"] for e in emails if e.get("primary") and e.get("verified")),
        None,
    )
    return Identidade(sujeito=str(int(perfil["id"])), email=principal)


def usuario_vinculado(sessao: Session, nome: str, sujeito: str) -> Usuario | None:
    vinculo = sessao.scalars(
        select(VinculoOAuth).where(VinculoOAuth.provedor == nome, VinculoOAuth.sujeito == sujeito)
    ).first()
    return sessao.get(Usuario, vinculo.usuario_id) if vinculo else None


def vincular(sessao: Session, usuario: Usuario, nome: str, identidade: Identidade) -> None:
    rotulo = PROVEDORES[nome].rotulo
    existente = sessao.scalars(
        select(VinculoOAuth).where(
            VinculoOAuth.provedor == nome, VinculoOAuth.sujeito == identidade.sujeito
        )
    ).first()
    if existente is not None:
        if existente.usuario_id != usuario.id:
            raise ContaError(f"Esta conta do {rotulo} já está ligada a outro usuário.", status=409)
        existente.email = identidade.email
        return
    atual = sessao.scalars(
        select(VinculoOAuth).where(
            VinculoOAuth.usuario_id == usuario.id, VinculoOAuth.provedor == nome
        )
    ).first()
    if atual is not None:
        raise ContaError(
            f"Você já ligou uma conta do {rotulo}. Desligue a atual antes de ligar outra.",
            status=409,
        )
    sessao.add(
        VinculoOAuth(
            usuario_id=usuario.id,
            provedor=nome,
            sujeito=identidade.sujeito,
            email=identidade.email,
            criado_em=agora(),
        )
    )


def vinculos(sessao: Session, usuario: Usuario) -> list[VinculoOAuth]:
    return list(
        sessao.scalars(
            select(VinculoOAuth)
            .where(VinculoOAuth.usuario_id == usuario.id)
            .order_by(VinculoOAuth.provedor)
        )
    )


def desvincular(sessao: Session, usuario: Usuario, nome: str) -> None:
    sessao.execute(
        delete(VinculoOAuth).where(
            VinculoOAuth.usuario_id == usuario.id, VinculoOAuth.provedor == nome
        )
    )

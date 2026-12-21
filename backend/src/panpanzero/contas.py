"""Contas por convite: senhas, sessões, 2FA (TOTP), códigos de recuperação e convites.

Decisões (ADR 0008):
- Senha com Argon2id nos parâmetros padrão do argon2-cffi (perfil RFC 9106 de baixa
  memória: 64 MiB, t=3, p=4), acima do mínimo da OWASP (19 MiB, t=2, p=1).
- Senha de 15 a 128 caracteres, sem regras de composição (OWASP Authentication Cheat Sheet).
- Tokens aleatórios de 256 bits; no banco fica só o SHA-256 deles.
- 2FA obrigatório para o dono da instalação; opcional para os demais.
"""

import base64
import contextlib
import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache

import pyotp
import segno
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from panpanzero.config import get_settings
from panpanzero.modelos import (
    AlertaEnviado,
    AssinaturaAlerta,
    CodigoRecuperacao,
    Convite,
    EstadoOAuth,
    SessaoUsuario,
    Usuario,
    VinculoOAuth,
)

SENHA_MIN = 15
SENHA_MAX = 128
SESSAO_DURACAO = timedelta(days=7)
SESSAO_INATIVIDADE = timedelta(hours=24)
DESAFIO_2FA_DURACAO = timedelta(minutes=5)
CONVITE_DURACAO = timedelta(days=7)
REDEFINICAO_DURACAO = timedelta(hours=24)
CODIGOS_RECUPERACAO = 10
EMISSOR_TOTP = "Pan-Pan Zero"

_hasher = PasswordHasher()
# Cada cálculo usa 64 MiB. Limitar a 2 simultâneos protege a memória da VM (a API tem 512 MB)
# contra uma rajada de tentativas de login.
_CALCULOS = threading.BoundedSemaphore(2)
# Hash de referência: quem tenta um e-mail inexistente espera o mesmo tempo.
_HASH_FALSO = _hasher.hash(secrets.token_urlsafe(16))


class ContaError(Exception):
    """Erro com mensagem segura para mostrar a quem usa o sistema."""

    def __init__(self, mensagem: str, status: int = 400) -> None:
        super().__init__(mensagem)
        self.mensagem = mensagem
        self.status = status


def agora() -> datetime:
    return datetime.now(UTC)


def normalizar_email(email: str) -> str:
    return email.strip().lower()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def novo_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


# ------------------------------------------------------------------- senhas


def validar_senha(senha: str, email: str) -> None:
    if len(senha) < SENHA_MIN:
        raise ContaError(f"A senha precisa ter pelo menos {SENHA_MIN} caracteres.")
    if len(senha) > SENHA_MAX:
        raise ContaError(f"A senha pode ter no máximo {SENHA_MAX} caracteres.")
    if senha.strip().lower() == normalizar_email(email):
        raise ContaError("A senha não pode ser o seu e-mail.")


def gerar_hash_senha(senha: str) -> str:
    with _CALCULOS:
        return _hasher.hash(senha)


def conferir_senha(usuario: Usuario | None, senha: str) -> bool:
    """Confere a senha em tempo parecido exista ou não o usuário; atualiza o hash se preciso."""
    if usuario is None or not usuario.senha_hash:
        with _CALCULOS, contextlib.suppress(VerificationError):
            _hasher.verify(_HASH_FALSO, senha)
        return False
    try:
        with _CALCULOS:
            _hasher.verify(usuario.senha_hash, senha)
    except (VerificationError, InvalidHashError):
        return False
    if _hasher.check_needs_rehash(usuario.senha_hash):
        usuario.senha_hash = gerar_hash_senha(senha)
    return True


# ------------------------------------------------- limite de tentativas


@dataclass
class _Tentativas:
    falhas: list[float]


class LimiteTentativas:
    """Bloqueia por 15 minutos depois de 5 falhas para o mesmo alvo (e-mail ou convite).

    Fica em memória: reinicia com o processo. Suficiente para uma instância; com várias
    réplicas, trocar por um armazenamento compartilhado.
    """

    def __init__(self, maximo: int = 5, janela: float = 15 * 60) -> None:
        self.maximo = maximo
        self.janela = janela
        self._dados: dict[str, _Tentativas] = {}
        self._trava = threading.Lock()

    def _recentes(self, alvo: str, instante: float) -> list[float]:
        registro = self._dados.get(alvo)
        if registro is None:
            return []
        registro.falhas = [t for t in registro.falhas if instante - t < self.janela]
        return registro.falhas

    def bloqueado(self, alvo: str) -> bool:
        with self._trava:
            return len(self._recentes(alvo, time.monotonic())) >= self.maximo

    def falhou(self, alvo: str) -> None:
        with self._trava:
            instante = time.monotonic()
            self._recentes(alvo, instante)
            self._dados.setdefault(alvo, _Tentativas([])).falhas.append(instante)

    def limpar(self, alvo: str | None = None) -> None:
        with self._trava:
            if alvo is None:
                self._dados.clear()
            else:
                self._dados.pop(alvo, None)


LIMITE = LimiteTentativas()


# -------------------------------------------------------------- cifra TOTP


@lru_cache
def chave_servidor() -> bytes:
    """Chave do servidor (PANPAN_CHAVE_SECRETA). Cifra o 2FA e assina links de descadastro."""
    settings = get_settings()
    if settings.chave_secreta is not None:
        return settings.chave_secreta.get_secret_value().encode()
    if settings.environment == "production":
        raise RuntimeError("defina PANPAN_CHAVE_SECRETA (veja docs/operacao) antes de usar contas")
    # Só para desenvolvimento: chave fixa e pública. Nunca use em produção.
    return base64.urlsafe_b64encode(hashlib.sha256(b"panpanzero-dev").digest())


def _cifrador() -> Fernet:
    return Fernet(chave_servidor())


def cifrar(texto: str) -> str:
    return _cifrador().encrypt(texto.encode()).decode()


def decifrar(texto: str) -> str:
    try:
        return _cifrador().decrypt(texto.encode()).decode()
    except InvalidToken as erro:
        raise RuntimeError("segredo 2FA ilegível: a PANPAN_CHAVE_SECRETA mudou?") from erro


# --------------------------------------------------------------------- 2FA


def iniciar_2fa(usuario: Usuario) -> tuple[str, str, str]:
    """Gera um segredo novo (ainda inativo). Devolve (segredo, URI otpauth, QR em SVG)."""
    if usuario.totp_ativo:
        raise ContaError("A verificação em duas etapas já está ativa.")
    segredo = pyotp.random_base32()
    usuario.totp_segredo_cifrado = cifrar(segredo)
    uri = pyotp.TOTP(segredo).provisioning_uri(name=usuario.email, issuer_name=EMISSOR_TOTP)
    # Preto no branco: leitores de QR falham com cores invertidas.
    svg = segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#000", light="#fff")
    return segredo, uri, svg


def conferir_totp(usuario: Usuario, codigo: str) -> bool:
    """Aceita o código do passo atual ou do vizinho, uma única vez."""
    if not usuario.totp_segredo_cifrado:
        return False
    codigo = codigo.strip().replace(" ", "")
    if not (codigo.isdigit() and len(codigo) == 6):
        return False
    totp = pyotp.TOTP(decifrar(usuario.totp_segredo_cifrado))
    passo_atual = totp.timecode(agora())
    for passo in (passo_atual - 1, passo_atual, passo_atual + 1):
        if usuario.totp_ultimo_passo is not None and passo <= usuario.totp_ultimo_passo:
            continue
        if secrets.compare_digest(totp.generate_otp(passo), codigo):
            usuario.totp_ultimo_passo = passo
            return True
    return False


def confirmar_2fa(sessao: Session, usuario: Usuario, codigo: str) -> list[str]:
    """Ativa o 2FA e devolve os códigos de recuperação (mostrados uma única vez)."""
    if usuario.totp_ativo:
        raise ContaError("A verificação em duas etapas já está ativa.")
    if not conferir_totp(usuario, codigo):
        raise ContaError("Código inválido. Confira o horário do celular e tente de novo.")
    usuario.totp_ativo = True
    return gerar_codigos_recuperacao(sessao, usuario)


def gerar_codigos_recuperacao(sessao: Session, usuario: Usuario) -> list[str]:
    sessao.execute(delete(CodigoRecuperacao).where(CodigoRecuperacao.usuario_id == usuario.id))
    codigos = ["-".join(secrets.token_hex(3) for _ in range(2)) for _ in range(CODIGOS_RECUPERACAO)]
    sessao.add_all(
        CodigoRecuperacao(usuario_id=usuario.id, codigo_hash=hash_token(c)) for c in codigos
    )
    return codigos


def usar_codigo_recuperacao(sessao: Session, usuario: Usuario, codigo: str) -> bool:
    alvo = hash_token(codigo.strip().lower())
    registro = sessao.scalars(
        select(CodigoRecuperacao).where(
            CodigoRecuperacao.usuario_id == usuario.id,
            CodigoRecuperacao.codigo_hash == alvo,
            CodigoRecuperacao.usado_em.is_(None),
        )
    ).first()
    if registro is None:
        return False
    registro.usado_em = agora()
    return True


def conferir_segundo_fator(sessao: Session, usuario: Usuario, codigo: str) -> bool:
    """Código do autenticador (6 dígitos) ou código de recuperação."""
    if "-" in codigo:
        return usar_codigo_recuperacao(sessao, usuario, codigo)
    return conferir_totp(usuario, codigo)


# ----------------------------------------------------------------- sessões


def criar_sessao(sessao: Session, usuario: Usuario, *, pendente_2fa: bool) -> str:
    token, token_hash = novo_token()
    momento = agora()
    duracao = DESAFIO_2FA_DURACAO if pendente_2fa else SESSAO_DURACAO
    sessao.add(
        SessaoUsuario(
            token_hash=token_hash,
            usuario_id=usuario.id,
            estado="pendente_2fa" if pendente_2fa else "ativa",
            criada_em=momento,
            expira_em=momento + duracao,
            ultimo_uso_em=momento,
        )
    )
    if not pendente_2fa:
        usuario.ultimo_acesso_em = momento
    return token


def sessao_do_token(
    sessao: Session, token: str, estado: str = "ativa"
) -> tuple[SessaoUsuario, Usuario] | None:
    registro = sessao.get(SessaoUsuario, hash_token(token))
    momento = agora()
    if registro is None or registro.estado != estado:
        return None
    vencida = momento >= registro.expira_em
    if estado == "ativa":
        vencida = vencida or momento - registro.ultimo_uso_em >= SESSAO_INATIVIDADE
    if vencida:
        sessao.delete(registro)
        sessao.commit()
        return None
    usuario = sessao.get(Usuario, registro.usuario_id)
    if usuario is None:
        return None
    if momento - registro.ultimo_uso_em >= timedelta(minutes=5):
        registro.ultimo_uso_em = momento
        sessao.commit()
    return registro, usuario


def encerrar_sessoes(sessao: Session, usuario: Usuario, exceto: str | None = None) -> None:
    consulta = delete(SessaoUsuario).where(SessaoUsuario.usuario_id == usuario.id)
    if exceto is not None:
        consulta = consulta.where(SessaoUsuario.token_hash != exceto)
    sessao.execute(consulta)


# ----------------------------------------------------------------- convites


def criar_convite(
    sessao: Session,
    email: str,
    *,
    papel: str = "membro",
    tipo: str = "cadastro",
    criado_por: Usuario | None = None,
) -> str:
    email = normalizar_email(email)
    if "@" not in email or len(email) > 254:
        raise ContaError("Informe um e-mail válido.")
    existente = sessao.scalars(select(Usuario).where(Usuario.email == email)).first()
    if tipo == "cadastro" and existente is not None:
        raise ContaError("Já existe uma conta com esse e-mail.")
    if tipo == "redefinicao" and existente is None:
        raise ContaError("Não existe conta com esse e-mail.")
    # Um convite novo invalida os pendentes do mesmo e-mail.
    for antigo in sessao.scalars(
        select(Convite).where(Convite.email == email, Convite.usado_em.is_(None))
    ):
        antigo.usado_em = agora()
    token, token_hash = novo_token()
    momento = agora()
    sessao.add(
        Convite(
            token_hash=token_hash,
            tipo=tipo,
            email=email,
            papel=papel,
            criado_por_id=criado_por.id if criado_por else None,
            criado_em=momento,
            expira_em=momento + (CONVITE_DURACAO if tipo == "cadastro" else REDEFINICAO_DURACAO),
        )
    )
    return token


def convite_valido(sessao: Session, token: str) -> Convite:
    convite = sessao.get(Convite, hash_token(token))
    if convite is None or convite.usado_em is not None or agora() >= convite.expira_em:
        raise ContaError("Este link é inválido ou expirou. Peça um novo.", status=404)
    return convite


def aceitar_convite(sessao: Session, token: str, nome: str, senha: str) -> Usuario:
    convite = convite_valido(sessao, token)
    validar_senha(senha, convite.email)
    nome = " ".join(nome.split())[:100]
    momento = agora()
    if convite.tipo == "cadastro":
        if not nome:
            raise ContaError("Informe como quer ser chamado.")
        usuario = Usuario(
            email=convite.email,
            nome=nome,
            papel=convite.papel,
            senha_hash=gerar_hash_senha(senha),
            totp_ativo=False,
            preferencias={},
            criado_em=momento,
        )
        sessao.add(usuario)
        sessao.flush()
    else:
        existente = sessao.scalars(select(Usuario).where(Usuario.email == convite.email)).first()
        if existente is None:
            raise ContaError("Este link é inválido ou expirou. Peça um novo.", status=404)
        usuario = existente
        usuario.senha_hash = gerar_hash_senha(senha)
        # Redefinir acesso também zera o 2FA: o celular pode ter sido perdido.
        usuario.totp_ativo = False
        usuario.totp_segredo_cifrado = None
        usuario.totp_ultimo_passo = None
        sessao.execute(delete(CodigoRecuperacao).where(CodigoRecuperacao.usuario_id == usuario.id))
        # E desliga Google e GitHub: a conta ligada pode ser a causa do problema.
        apagar_vinculos(sessao, usuario)
        encerrar_sessoes(sessao, usuario)
    convite.usado_em = momento
    return usuario


def apagar_vinculos(sessao: Session, usuario: Usuario) -> None:
    """Remove as contas do Google e do GitHub ligadas e os pedidos de login em andamento."""
    sessao.execute(delete(VinculoOAuth).where(VinculoOAuth.usuario_id == usuario.id))
    sessao.execute(delete(EstadoOAuth).where(EstadoOAuth.usuario_id == usuario.id))


def excluir_conta(sessao: Session, usuario: Usuario) -> None:
    if usuario.papel == "dono":
        donos = sessao.scalars(select(Usuario.id).where(Usuario.papel == "dono")).all()
        if len(donos) <= 1:
            raise ContaError(
                "Você é o único dono desta instalação. Convide outro dono antes de excluir a conta."
            )
    encerrar_sessoes(sessao, usuario)
    sessao.execute(delete(CodigoRecuperacao).where(CodigoRecuperacao.usuario_id == usuario.id))
    apagar_vinculos(sessao, usuario)
    sessao.execute(delete(AssinaturaAlerta).where(AssinaturaAlerta.usuario_id == usuario.id))
    sessao.execute(delete(AlertaEnviado).where(AlertaEnviado.usuario_id == usuario.id))
    for convite in sessao.scalars(select(Convite).where(Convite.criado_por_id == usuario.id)):
        convite.criado_por_id = None
    sessao.execute(delete(Convite).where(Convite.email == usuario.email))
    sessao.delete(usuario)

"""API de contas (/v1/conta). O token vai no cabeçalho Authorization: Bearer <token>.

Quem guarda o token é o servidor do site (SvelteKit), num cookie HttpOnly; o navegador
nunca o vê em JavaScript. Como a API não lê cookies, não há risco de CSRF aqui.
"""

import json
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from panpanzero import contas, email_envio, emails, oauth
from panpanzero.analise_indicador import ResultadoIndicador, analisar_indicador
from panpanzero.api_v1 import ClienteHttpDep
from panpanzero.contas import LIMITE, ContaError
from panpanzero.db import obter_sessao
from panpanzero.indicadores import IndicadorInvalidoError
from panpanzero.modelos import AssinaturaAlerta, Convite, SessaoUsuario, Usuario
from panpanzero.reputacao import PLUGINS

router = APIRouter(prefix="/v1/conta", tags=["conta"])
SessaoDep = Annotated[Session, Depends(obter_sessao)]


def _erro(erro: ContaError) -> HTTPException:
    return HTTPException(status_code=erro.status, detail=erro.mensagem)


def _token(authorization: Annotated[str | None, Header()] = None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Entre na sua conta.")
    return authorization.removeprefix("Bearer ").strip()


TokenDep = Annotated[str, Depends(_token)]


def _logado(sessao: SessaoDep, token: TokenDep) -> tuple[SessaoUsuario, Usuario]:
    achado = contas.sessao_do_token(sessao, token)
    if achado is None:
        raise HTTPException(status_code=401, detail="Sua sessão expirou. Entre de novo.")
    return achado


LogadoDep = Annotated[tuple[SessaoUsuario, Usuario], Depends(_logado)]


def _completo(logado: LogadoDep) -> Usuario:
    """Exige que o dono já tenha ativado o 2FA antes de usar o resto da conta."""
    _, usuario = logado
    if usuario.papel == "dono" and not usuario.totp_ativo:
        raise HTTPException(
            status_code=403, detail="Ative a verificação em duas etapas para continuar."
        )
    return usuario


UsuarioDep = Annotated[Usuario, Depends(_completo)]


def _dono(usuario: UsuarioDep) -> Usuario:
    if usuario.papel != "dono":
        raise HTTPException(status_code=403, detail="Só o dono da instalação pode fazer isso.")
    return usuario


DonoDep = Annotated[Usuario, Depends(_dono)]


# ------------------------------------------------------------------- modelos


class Credenciais(BaseModel):
    email: str = Field(max_length=254)
    senha: str = Field(max_length=contas.SENHA_MAX)


class Codigo(BaseModel):
    codigo: str = Field(max_length=32)


class SessaoOut(BaseModel):
    estado: Literal["ativa", "pendente_2fa"]
    token: str


class UsuarioOut(BaseModel):
    email: str
    nome: str
    papel: Literal["dono", "membro"]
    totp_ativo: bool
    precisa_ativar_2fa: bool
    preferencias: dict[str, Any]
    criado_em: datetime


def _usuario_out(usuario: Usuario) -> UsuarioOut:
    return UsuarioOut(
        email=usuario.email,
        nome=usuario.nome,
        papel=usuario.papel,  # type: ignore[arg-type]
        totp_ativo=usuario.totp_ativo,
        precisa_ativar_2fa=usuario.papel == "dono" and not usuario.totp_ativo,
        preferencias=usuario.preferencias or {},
        criado_em=usuario.criado_em,
    )


def _executar[T](sessao: Session, acao: Callable[[], T]) -> T:
    try:
        resultado = acao()
    except ContaError as erro:
        sessao.rollback()
        raise _erro(erro) from erro
    sessao.commit()
    return resultado


# ------------------------------------------------------------------- entrar

MENSAGEM_LOGIN = "E-mail ou senha incorretos."
MENSAGEM_BLOQUEIO = "Muitas tentativas. Espere 15 minutos e tente de novo."


@router.post("/entrar", response_model=SessaoOut)
def entrar(dados: Credenciais, sessao: SessaoDep) -> SessaoOut:
    email = contas.normalizar_email(dados.email)
    alvo = f"login:{email}"
    if LIMITE.bloqueado(alvo):
        raise HTTPException(status_code=429, detail=MENSAGEM_BLOQUEIO)
    usuario = sessao.scalars(select(Usuario).where(Usuario.email == email)).first()
    if not contas.conferir_senha(usuario, dados.senha) or usuario is None:
        LIMITE.falhou(alvo)
        raise HTTPException(status_code=401, detail=MENSAGEM_LOGIN)
    LIMITE.limpar(alvo)
    pendente = usuario.totp_ativo
    token = contas.criar_sessao(sessao, usuario, pendente_2fa=pendente)
    sessao.commit()
    return SessaoOut(estado="pendente_2fa" if pendente else "ativa", token=token)


@router.post("/entrar/2fa", response_model=SessaoOut)
def entrar_2fa(dados: Codigo, sessao: SessaoDep, token: TokenDep) -> SessaoOut:
    achado = contas.sessao_do_token(sessao, token, estado="pendente_2fa")
    if achado is None:
        raise HTTPException(status_code=401, detail="O tempo para o código acabou. Entre de novo.")
    desafio, usuario = achado
    alvo = f"2fa:{usuario.id}"
    if LIMITE.bloqueado(alvo):
        raise HTTPException(status_code=429, detail=MENSAGEM_BLOQUEIO)
    if not contas.conferir_segundo_fator(sessao, usuario, dados.codigo):
        LIMITE.falhou(alvo)
        sessao.commit()
        raise HTTPException(status_code=401, detail="Código inválido.")
    LIMITE.limpar(alvo)
    sessao.delete(desafio)
    novo = contas.criar_sessao(sessao, usuario, pendente_2fa=False)
    sessao.commit()
    return SessaoOut(estado="ativa", token=novo)


@router.post("/sair", status_code=204)
def sair(logado: LogadoDep, sessao: SessaoDep) -> Response:
    registro, _ = logado
    sessao.delete(registro)
    sessao.commit()
    return Response(status_code=204)


@router.get("/eu", response_model=UsuarioOut)
def eu(logado: LogadoDep) -> UsuarioOut:
    return _usuario_out(logado[1])


class Preferencias(BaseModel):
    missao: Literal["low", "medium", "high"]


@router.put("/preferencias", response_model=UsuarioOut)
def salvar_preferencias(dados: Preferencias, usuario: UsuarioDep, sessao: SessaoDep) -> UsuarioOut:
    usuario.preferencias = {**(usuario.preferencias or {}), "missao": dados.missao}
    sessao.commit()
    return _usuario_out(usuario)


class TrocaSenha(BaseModel):
    senha_atual: str = Field(max_length=contas.SENHA_MAX)
    senha_nova: str = Field(max_length=contas.SENHA_MAX)


@router.post("/senha", status_code=204)
def trocar_senha(
    dados: TrocaSenha,
    logado: LogadoDep,
    usuario: UsuarioDep,
    sessao: SessaoDep,
    tarefas: BackgroundTasks,
) -> Response:
    if not contas.conferir_senha(usuario, dados.senha_atual):
        raise HTTPException(status_code=401, detail="A senha atual está incorreta.")

    def acao() -> None:
        contas.validar_senha(dados.senha_nova, usuario.email)
        usuario.senha_hash = contas.gerar_hash_senha(dados.senha_nova)
        contas.encerrar_sessoes(sessao, usuario, exceto=logado[0].token_hash)

    _executar(sessao, acao)
    tarefas.add_task(emails.enviar_aviso, usuario.email, "senha")
    return Response(status_code=204)


# ---------------------------------------------------------------------- 2FA


class Inicio2fa(BaseModel):
    segredo: str
    uri: str
    qr_data_uri: str


class Codigos(BaseModel):
    codigos_recuperacao: list[str]


@router.post("/2fa/iniciar", response_model=Inicio2fa)
def iniciar_2fa(logado: LogadoDep, sessao: SessaoDep) -> Inicio2fa:
    usuario = logado[1]
    segredo, uri, svg = _executar(sessao, lambda: contas.iniciar_2fa(usuario))
    return Inicio2fa(segredo=segredo, uri=uri, qr_data_uri=svg)


@router.post("/2fa/confirmar", response_model=Codigos)
def confirmar_2fa(
    dados: Codigo, logado: LogadoDep, sessao: SessaoDep, tarefas: BackgroundTasks
) -> Codigos:
    usuario = logado[1]
    alvo = f"2fa:{usuario.id}"
    if LIMITE.bloqueado(alvo):
        raise HTTPException(status_code=429, detail=MENSAGEM_BLOQUEIO)
    try:
        codigos = contas.confirmar_2fa(sessao, usuario, dados.codigo)
    except ContaError as erro:
        LIMITE.falhou(alvo)
        sessao.rollback()
        raise _erro(erro) from erro
    sessao.commit()
    tarefas.add_task(emails.enviar_aviso, usuario.email, "2fa")
    return Codigos(codigos_recuperacao=codigos)


class Confirmacao(BaseModel):
    senha: str = Field(max_length=contas.SENHA_MAX)
    codigo: str | None = Field(None, max_length=32)


def _confirmar_identidade(sessao: Session, usuario: Usuario, dados: Confirmacao) -> None:
    """Ações sensíveis pedem a senha e, com 2FA ativo, também o código."""
    alvo = f"confirmar:{usuario.id}"
    if LIMITE.bloqueado(alvo):
        raise HTTPException(status_code=429, detail=MENSAGEM_BLOQUEIO)
    ok = contas.conferir_senha(usuario, dados.senha)
    if ok and usuario.totp_ativo:
        ok = bool(dados.codigo) and contas.conferir_segundo_fator(
            sessao, usuario, dados.codigo or ""
        )
    if not ok:
        LIMITE.falhou(alvo)
        sessao.commit()
        raise HTTPException(status_code=401, detail="Senha ou código incorretos.")
    LIMITE.limpar(alvo)


@router.post("/2fa/codigos", response_model=Codigos)
def novos_codigos(
    dados: Confirmacao, usuario: UsuarioDep, sessao: SessaoDep, tarefas: BackgroundTasks
) -> Codigos:
    if not usuario.totp_ativo:
        raise HTTPException(status_code=400, detail="Ative a verificação em duas etapas antes.")
    _confirmar_identidade(sessao, usuario, dados)
    codigos = contas.gerar_codigos_recuperacao(sessao, usuario)
    sessao.commit()
    tarefas.add_task(emails.enviar_aviso, usuario.email, "codigos")
    return Codigos(codigos_recuperacao=codigos)


# ------------------------------------------------------ exportar e excluir


@router.get("/exportar")
def exportar(usuario: UsuarioDep, sessao: SessaoDep) -> Response:
    """Todos os dados pessoais guardados sobre você (LGPD, art. 18)."""
    sessoes = sessao.scalars(
        select(SessaoUsuario).where(SessaoUsuario.usuario_id == usuario.id)
    ).all()
    convites = sessao.scalars(select(Convite).where(Convite.criado_por_id == usuario.id)).all()
    dados = {
        "conta": _usuario_out(usuario).model_dump(mode="json"),
        "ultimo_acesso_em": usuario.ultimo_acesso_em.isoformat()
        if usuario.ultimo_acesso_em
        else None,
        "sessoes": [
            {
                "estado": s.estado,
                "criada_em": s.criada_em.isoformat(),
                "ultimo_uso_em": s.ultimo_uso_em.isoformat(),
                "expira_em": s.expira_em.isoformat(),
            }
            for s in sessoes
        ],
        "contas_ligadas": [
            {"provedor": v.provedor, "email": v.email, "criado_em": v.criado_em.isoformat()}
            for v in oauth.vinculos(sessao, usuario)
        ],
        "alertas_por_email": (
            {"niveis": assinatura.niveis, "desde": assinatura.criada_em.isoformat()}
            if (assinatura := sessao.get(AssinaturaAlerta, usuario.id))
            else None
        ),
        "convites_criados": [
            {"email": c.email, "tipo": c.tipo, "criado_em": c.criado_em.isoformat()}
            for c in convites
        ],
        "observacao": "Não guardamos endereço IP, senha em texto nem histórico de consultas.",
    }
    return Response(
        content=json.dumps(dados, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="panpanzero-meus-dados.json"'},
    )


@router.post("/excluir", status_code=204)
def excluir(
    dados: Confirmacao, usuario: UsuarioDep, sessao: SessaoDep, tarefas: BackgroundTasks
) -> Response:
    _confirmar_identidade(sessao, usuario, dados)
    email = usuario.email
    _executar(sessao, lambda: contas.excluir_conta(sessao, usuario))
    tarefas.add_task(emails.enviar_aviso, email, "excluida")
    return Response(status_code=204)


# ----------------------------------------------------------------- convites


class ConviteOut(BaseModel):
    email: str
    tipo: Literal["cadastro", "redefinicao"]
    papel: Literal["dono", "membro"]
    expira_em: datetime


@router.get("/convites/{token}", response_model=ConviteOut)
def ver_convite(token: str, sessao: SessaoDep) -> ConviteOut:
    convite = _executar(sessao, lambda: contas.convite_valido(sessao, token))
    return ConviteOut(
        email=convite.email,
        tipo=convite.tipo,  # type: ignore[arg-type]
        papel=convite.papel,  # type: ignore[arg-type]
        expira_em=convite.expira_em,
    )


class Aceite(BaseModel):
    nome: str = Field("", max_length=100)
    senha: str = Field(max_length=contas.SENHA_MAX)


@router.post("/convites/{token}", response_model=SessaoOut)
def aceitar_convite(token: str, dados: Aceite, sessao: SessaoDep) -> SessaoOut:
    def acao() -> str:
        usuario = contas.aceitar_convite(sessao, token, dados.nome, dados.senha)
        return contas.criar_sessao(sessao, usuario, pendente_2fa=False)

    return SessaoOut(estado="ativa", token=_executar(sessao, acao))


class NovoConvite(BaseModel):
    email: str = Field(max_length=254)
    papel: Literal["dono", "membro"] = "membro"


class LinkOut(BaseModel):
    caminho: str
    email: str
    expira_em: datetime
    # True se o servidor de e-mail aceitou a mensagem com o link (ADR 0011).
    # False quando o e-mail não está configurado ou falhou: o dono copia o link.
    email_enviado: bool = False


def _link(sessao: Session, token: str) -> LinkOut:
    convite = contas.convite_valido(sessao, token)
    caminho = f"/convite/{token}"
    enviado = email_envio.configurado() and emails.enviar_convite(
        convite.email, caminho, convite.expira_em, redefinicao=convite.tipo == "redefinicao"
    )
    return LinkOut(
        caminho=caminho, email=convite.email, expira_em=convite.expira_em, email_enviado=enviado
    )


@router.post("/convites", response_model=LinkOut)
def convidar(dados: NovoConvite, dono: DonoDep, sessao: SessaoDep) -> LinkOut:
    """Gera um link de uso único (7 dias). O dono envia o link pelo canal que preferir."""
    token = _executar(
        sessao,
        lambda: contas.criar_convite(sessao, dados.email, papel=dados.papel, criado_por=dono),
    )
    return _link(sessao, token)


class MembroOut(BaseModel):
    email: str
    nome: str
    papel: Literal["dono", "membro"]
    totp_ativo: bool
    criado_em: datetime
    ultimo_acesso_em: datetime | None


@router.get("/membros", response_model=list[MembroOut])
def membros(_dono: DonoDep, sessao: SessaoDep) -> list[MembroOut]:
    return [
        MembroOut.model_validate(u, from_attributes=True)
        for u in sessao.scalars(select(Usuario).order_by(Usuario.criado_em))
    ]


class AlvoMembro(BaseModel):
    email: str = Field(max_length=254)


@router.post("/membros/redefinir", response_model=LinkOut)
def redefinir_acesso(dados: AlvoMembro, dono: DonoDep, sessao: SessaoDep) -> LinkOut:
    """Link (24 h) para a pessoa criar senha nova; também desativa o 2FA dela."""
    token = _executar(
        sessao,
        lambda: contas.criar_convite(sessao, dados.email, tipo="redefinicao", criado_por=dono),
    )
    return _link(sessao, token)


@router.post("/membros/remover", status_code=204)
def remover_membro(
    dados: AlvoMembro, dono: DonoDep, sessao: SessaoDep, tarefas: BackgroundTasks
) -> Response:
    email = contas.normalizar_email(dados.email)
    if email == dono.email:
        raise HTTPException(status_code=400, detail="Para excluir a sua conta, use Minha conta.")
    alvo = sessao.scalars(select(Usuario).where(Usuario.email == email)).first()
    if alvo is None:
        raise HTTPException(status_code=404, detail="Não existe conta com esse e-mail.")
    _executar(sessao, lambda: contas.excluir_conta(sessao, alvo))
    tarefas.add_task(emails.enviar_aviso, email, "removida")
    return Response(status_code=204)


# ------------------------------------------------------ Google e GitHub (ADR 0009)

ProvedorPath = Literal["google", "github"]


class ProvedorOut(BaseModel):
    nome: str
    rotulo: str


@router.get("/oauth/provedores", response_model=list[ProvedorOut])
def provedores_oauth() -> list[ProvedorOut]:
    """Provedores configurados neste servidor. Sem configuração, a lista vem vazia."""
    return [ProvedorOut(nome=p.nome, rotulo=p.rotulo) for p in oauth.habilitados()]


class InicioOAuth(BaseModel):
    url: str
    estado: str


@router.post("/oauth/{provedor}/entrar", response_model=InicioOAuth)
def oauth_entrar(provedor: ProvedorPath, sessao: SessaoDep) -> InicioOAuth:
    url, estado = _executar(sessao, lambda: oauth.iniciar(sessao, provedor, "entrar"))
    return InicioOAuth(url=url, estado=estado)


@router.post("/oauth/{provedor}/vincular", response_model=InicioOAuth)
def oauth_vincular(
    provedor: ProvedorPath, dados: Confirmacao, usuario: UsuarioDep, sessao: SessaoDep
) -> InicioOAuth:
    """Ligar uma conta externa pede a senha (e o código, com 2FA ativo)."""
    _confirmar_identidade(sessao, usuario, dados)
    url, estado = _executar(sessao, lambda: oauth.iniciar(sessao, provedor, "vincular", usuario))
    return InicioOAuth(url=url, estado=estado)


class RetornoOAuth(BaseModel):
    estado: str = Field(max_length=128)
    codigo: str = Field(max_length=2048)


class ConclusaoOAuth(BaseModel):
    finalidade: Literal["entrar", "vincular"]
    sessao: SessaoOut | None = None


@router.post("/oauth/{provedor}/concluir", response_model=ConclusaoOAuth)
def oauth_concluir(
    provedor: ProvedorPath,
    dados: RetornoOAuth,
    sessao: SessaoDep,
    cliente: ClienteHttpDep,
    tarefas: BackgroundTasks,
) -> ConclusaoOAuth:
    rotulo = oauth.PROVEDORES[provedor].rotulo
    try:
        resultado = oauth.concluir(sessao, cliente, provedor, dados.estado, dados.codigo)
    except ContaError as erro:
        raise _erro(erro) from erro
    if resultado.finalidade == "vincular":
        usuario = sessao.get(Usuario, resultado.usuario_id) if resultado.usuario_id else None
        if usuario is None:
            raise HTTPException(status_code=400, detail="Entre de novo para ligar a conta.")
        _executar(sessao, lambda: oauth.vincular(sessao, usuario, provedor, resultado.identidade))
        tarefas.add_task(emails.enviar_aviso, usuario.email, f"ligada_{provedor}")
        return ConclusaoOAuth(finalidade="vincular")
    achado = oauth.usuario_vinculado(sessao, provedor, resultado.identidade.sujeito)
    if achado is None:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Esta conta do {rotulo} não está ligada a nenhum usuário. Entre com e-mail e "
                f"senha e ligue o {rotulo} em Minha conta."
            ),
        )
    pendente = achado.totp_ativo
    token = contas.criar_sessao(sessao, achado, pendente_2fa=pendente)
    sessao.commit()
    return ConclusaoOAuth(
        finalidade="entrar",
        sessao=SessaoOut(estado="pendente_2fa" if pendente else "ativa", token=token),
    )


class VinculoOut(BaseModel):
    provedor: str
    rotulo: str
    email: str | None
    criado_em: datetime


@router.get("/oauth/vinculos", response_model=list[VinculoOut])
def oauth_vinculos(usuario: UsuarioDep, sessao: SessaoDep) -> list[VinculoOut]:
    return [
        VinculoOut(
            provedor=v.provedor,
            rotulo=oauth.PROVEDORES[v.provedor].rotulo,
            email=v.email,
            criado_em=v.criado_em,
        )
        for v in oauth.vinculos(sessao, usuario)
    ]


@router.post("/oauth/{provedor}/desvincular", status_code=204)
def oauth_desvincular(
    provedor: ProvedorPath, usuario: UsuarioDep, sessao: SessaoDep, tarefas: BackgroundTasks
) -> Response:
    ligada = any(v.provedor == provedor for v in oauth.vinculos(sessao, usuario))
    oauth.desvincular(sessao, usuario, provedor)
    sessao.commit()
    if ligada:
        tarefas.add_task(emails.enviar_aviso, usuario.email, f"desligada_{provedor}")
    return Response(status_code=204)


# --------------------------------------------------------------- modo pessoal (ADR 0010)


@router.get("/analise/indicador", response_model=ResultadoIndicador)
def indicador_pessoal(
    dono: DonoDep,
    sessao: SessaoDep,
    cliente: ClienteHttpDep,
    resposta: Response,
    valor: Annotated[str, Query(min_length=1, max_length=2048)],
) -> ResultadoIndicador:
    """Consulta também as fontes de uso só pessoal, com as chaves do dono. Só o dono usa.

    O indicador não é gravado, e o resultado não pode ir para cache compartilhado.
    """
    resposta.headers["cache-control"] = "no-store"
    try:
        return analisar_indicador(valor, sessao, cliente, PLUGINS, pessoal=True)
    except IndicadorInvalidoError as erro:
        raise HTTPException(status_code=422, detail=str(erro)) from erro

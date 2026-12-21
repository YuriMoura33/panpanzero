"""Rotas dos alertas Mayday/Pan-Pan por e-mail (ADR 0012)."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Response
from fastapi.responses import PlainTextResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from panpanzero import alertas, email_envio
from panpanzero.api_contas import UsuarioDep
from panpanzero.config import get_settings
from panpanzero.db import obter_sessao

SessaoDep = Annotated[Session, Depends(obter_sessao)]

conta = APIRouter(prefix="/v1/conta/alertas", tags=["conta"])
publico = APIRouter(prefix="/v1/alertas", tags=["alertas"])

Niveis = Literal["mayday", "mayday_panpan"] | None


class AlertasOut(BaseModel):
    niveis: Niveis
    email_configurado: bool


class AlertasIn(BaseModel):
    niveis: Niveis


@conta.get("", response_model=AlertasOut)
def ver_alertas(usuario: UsuarioDep, sessao: SessaoDep) -> AlertasOut:
    return AlertasOut(
        niveis=alertas.inscricao(sessao, usuario),  # type: ignore[arg-type]
        email_configurado=email_envio.configurado(),
    )


@conta.put("", response_model=AlertasOut)
def salvar_alertas(dados: AlertasIn, usuario: UsuarioDep, sessao: SessaoDep) -> AlertasOut:
    alertas.inscrever(sessao, usuario, dados.niveis)
    sessao.commit()
    return AlertasOut(niveis=dados.niveis, email_configurado=email_envio.configurado())


@publico.post("/descadastro/{token}", response_class=PlainTextResponse)
def descadastro_um_clique(token: str, sessao: SessaoDep) -> PlainTextResponse:
    """Descadastro em um clique (RFC 8058): o provedor de e-mail faz POST aqui, sem login.

    Responde 200 mesmo para token inválido ou já usado, sem redirecionar.
    """
    alertas.descadastrar(sessao, token[:200])
    return PlainTextResponse("Inscrição nos alertas cancelada.")


@publico.get("/descadastro/{token}")
def descadastro_pagina(token: str) -> Response:
    """Visitar o link (ou um antivírus que abre links) não descadastra: leva à confirmação."""
    site = get_settings().site_url.rstrip("/")
    return RedirectResponse(f"{site}/alertas/sair/{token[:200]}", status_code=303)

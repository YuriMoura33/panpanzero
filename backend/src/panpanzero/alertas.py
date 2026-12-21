"""Alertas Mayday/Pan-Pan por e-mail, enviados logo após cada coleta (ADR 0012).

- Mayday: falha nova no catálogo CISA KEV já usada por ransomware.
- Pan-Pan: falha nova com decisão SSVC Act, no perfil de missão da própria conta.

Só contas inscritas recebem (o cadastro é por convite). Cada CVE é avisada uma vez por
conta. Todo e-mail tem descadastro em um clique (RFC 8058) e um link manual.
"""

import base64
import hashlib
import hmac
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from panpanzero import email_envio
from panpanzero.config import get_settings
from panpanzero.contas import chave_servidor
from panpanzero.modelos import (
    AlertaEnviado,
    AssinaturaAlerta,
    AvaliacaoSsvc,
    Usuario,
    VulnerabilidadeExplorada,
)
from panpanzero.ssvc import ROTULO_MISSAO, avaliar

logger = logging.getLogger("panpanzero.alertas")

NIVEIS = {"mayday": {"mayday"}, "mayday_panpan": {"mayday", "panpan"}}
JANELA_DIAS = 7  # só falhas que entraram no catálogo nos últimos 7 dias
GUARDAR_DIAS = 30  # depois disso, o registro de "já avisado" é apagado
MAXIMO_POR_EMAIL = 25


@dataclass(frozen=True)
class Item:
    nivel: str
    vuln: VulnerabilidadeExplorada


# ------------------------------------------------------------------ descadastro


def _assinar(usuario_id: int, criada_em: datetime) -> str:
    mensagem = f"alertas:{usuario_id}:{criada_em.isoformat()}".encode()
    digest = hmac.new(chave_servidor(), mensagem, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def token_descadastro(assinatura: AssinaturaAlerta) -> str:
    return f"{assinatura.usuario_id}.{_assinar(assinatura.usuario_id, assinatura.criada_em)}"


def descadastrar(sessao: Session, token: str) -> bool:
    """Cancela a inscrição do token. Devolve False se o token não vale (ou já foi usado)."""
    usuario_id, _, assinatura_token = token.partition(".")
    if not usuario_id.isdigit() or not assinatura_token:
        return False
    assinatura = sessao.get(AssinaturaAlerta, int(usuario_id))
    if assinatura is None:
        return False
    esperado = _assinar(assinatura.usuario_id, assinatura.criada_em)
    if not hmac.compare_digest(esperado, assinatura_token):
        return False
    sessao.delete(assinatura)
    sessao.commit()
    return True


# ------------------------------------------------------------------ inscrição


def inscricao(sessao: Session, usuario: Usuario) -> str | None:
    assinatura = sessao.get(AssinaturaAlerta, usuario.id)
    return assinatura.niveis if assinatura else None


def inscrever(sessao: Session, usuario: Usuario, niveis: str | None) -> None:
    assinatura = sessao.get(AssinaturaAlerta, usuario.id)
    if niveis is None:
        if assinatura is not None:
            sessao.delete(assinatura)
        return
    if niveis not in NIVEIS:
        raise ValueError(niveis)
    if assinatura is None:
        sessao.add(
            AssinaturaAlerta(usuario_id=usuario.id, niveis=niveis, criada_em=datetime.now(UTC))
        )
    else:
        assinatura.niveis = niveis


# ------------------------------------------------------------------ envio


def _itens(
    sessao: Session, usuario: Usuario, niveis: set[str], novas: list[VulnerabilidadeExplorada]
) -> list[Item]:
    ja = set(
        sessao.scalars(select(AlertaEnviado.cve_id).where(AlertaEnviado.usuario_id == usuario.id))
    )
    missao = (usuario.preferencias or {}).get("missao", "medium")
    if missao not in ROTULO_MISSAO:
        missao = "medium"
    avaliacoes = {
        a.cve_id: a
        for a in sessao.scalars(
            select(AvaliacaoSsvc).where(AvaliacaoSsvc.cve_id.in_([v.cve_id for v in novas]))
        )
    }
    itens = []
    for v in novas:
        if v.cve_id in ja:
            continue
        if v.uso_ransomware_conhecido:
            nivel = "mayday"
        else:
            avaliado = avaliar(avaliacoes.get(v.cve_id), missao, exploracao_confirmada=True)
            nivel = "panpan" if avaliado and avaliado.decisao == "Act" else ""
        if nivel in niveis:
            itens.append(Item(nivel=nivel, vuln=v))
    itens.sort(key=lambda i: (i.nivel != "mayday", i.vuln.cve_id))
    return itens


def _produto(v: VulnerabilidadeExplorada) -> str:
    if v.produto.lower().startswith(v.fornecedor.lower()):
        return v.produto
    return f"{v.fornecedor} {v.produto}"


def montar_email(itens: list[Item], missao: str, link_sair: str) -> tuple[str, str]:
    maydays = sum(1 for i in itens if i.nivel == "mayday")
    panpans = len(itens) - maydays
    partes = []
    if maydays:
        partes.append(f"{maydays} Mayday")
    if panpans:
        partes.append(f"{panpans} Pan-Pan")
    assunto = f"Pan-Pan Zero: {' e '.join(partes)} no catálogo da CISA"
    site = get_settings().site_url.rstrip("/")
    linhas = [
        "Entraram no catálogo de vulnerabilidades exploradas da CISA (KEV) falhas que pedem "
        "atenção:",
        "",
    ]
    for item in itens[:MAXIMO_POR_EMAIL]:
        v = item.vuln
        rotulo = "MAYDAY · usada por ransomware" if item.nivel == "mayday" else "PAN-PAN · SSVC Act"
        linhas += [
            f"[{rotulo}] {v.cve_id} · {_produto(v)}",
            f"  {v.nome}",
            f"  Ação indicada pela CISA: {v.acao_requerida}",
            f"  Incluída em {v.data_inclusao:%d/%m/%Y}; prazo da CISA: {v.prazo:%d/%m/%Y}.",
            "",
        ]
    if len(itens) > MAXIMO_POR_EMAIL:
        linhas += [f"E mais {len(itens) - MAXIMO_POR_EMAIL} na visão técnica.", ""]
    linhas += [
        f"Pan-Pan usa a árvore SSVC da CISA com impacto {ROTULO_MISSAO[missao]} na missão, "
        "como escolhido em Minha conta.",
        f"Lista completa: {site}/tech",
        "",
        f"Para não receber mais estes alertas: {link_sair}",
    ]
    return assunto, "\n".join(linhas)


def processar(fabrica: sessionmaker[Session], agora: datetime | None = None) -> int:
    """Envia os alertas pendentes. Devolve quantos e-mails o servidor aceitou."""
    if not email_envio.configurado():
        return 0
    agora = agora or datetime.now(UTC)
    enviados = 0
    with fabrica() as sessao:
        sessao.execute(
            delete(AlertaEnviado).where(
                AlertaEnviado.enviado_em < agora - timedelta(days=GUARDAR_DIAS)
            )
        )
        sessao.commit()
        novas = list(
            sessao.scalars(
                select(VulnerabilidadeExplorada).where(
                    VulnerabilidadeExplorada.presente_no_catalogo.is_(True),
                    VulnerabilidadeExplorada.data_inclusao
                    >= (agora - timedelta(days=JANELA_DIAS - 1)).date(),
                )
            )
        )
        if not novas:
            return 0
        site = get_settings().site_url.rstrip("/")
        for assinatura, usuario in sessao.execute(
            select(AssinaturaAlerta, Usuario).join(
                Usuario, Usuario.id == AssinaturaAlerta.usuario_id
            )
        ).all():
            itens = _itens(sessao, usuario, NIVEIS.get(assinatura.niveis, set()), novas)
            if not itens:
                continue
            token = token_descadastro(assinatura)
            missao = (usuario.preferencias or {}).get("missao", "medium")
            missao = missao if missao in ROTULO_MISSAO else "medium"
            assunto, texto = montar_email(itens, missao, f"{site}/alertas/sair/{token}")
            cabecalhos = {
                # RFC 8058: o provedor de e-mail faz um POST neste endereço, sem login.
                "List-Unsubscribe": f"<{site}/v1/alertas/descadastro/{token}>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            }
            if not email_envio.enviar(usuario.email, assunto, texto, cabecalhos=cabecalhos):
                continue  # tenta de novo na próxima coleta
            sessao.add_all(
                AlertaEnviado(usuario_id=usuario.id, cve_id=i.vuln.cve_id, enviado_em=agora)
                for i in itens
            )
            sessao.commit()
            enviados += 1
    if enviados:
        logger.info("alertas enviados: %d e-mail(s)", enviados)
    return enviados

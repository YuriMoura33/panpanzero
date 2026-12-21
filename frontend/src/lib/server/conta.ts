// Conta: chamadas à API /v1/conta e cookies de sessão.
// O token da sessão fica só num cookie HttpOnly; o JavaScript do navegador nunca o lê.

import { redirect, type Cookies } from '@sveltejs/kit';
import { dev } from '$app/env';
import { API_URL } from './api';

export const COOKIE_SESSAO = 'pp_sessao';
export const COOKIE_DESAFIO = 'pp_desafio';
const SETE_DIAS = 60 * 60 * 24 * 7;
const CINCO_MINUTOS = 60 * 5;

export type Usuario = App.Usuario;

export type Resposta<T> = { ok: true; dados: T } | { ok: false; status: number; mensagem: string };

/** Chama a API de contas. Nunca lança: erros viram mensagens para a tela. */
export async function chamar<T>(
	fetchFn: typeof fetch,
	metodo: 'GET' | 'POST' | 'PUT',
	caminho: string,
	opcoes: { token?: string | null; corpo?: unknown } = {}
): Promise<Resposta<T>> {
	const cabecalhos: Record<string, string> = {};
	if (opcoes.token) cabecalhos.authorization = `Bearer ${opcoes.token}`;
	if (opcoes.corpo !== undefined) cabecalhos['content-type'] = 'application/json';
	try {
		const resposta = await fetchFn(`${API_URL}/v1/conta${caminho}`, {
			method: metodo,
			headers: cabecalhos,
			body: opcoes.corpo === undefined ? undefined : JSON.stringify(opcoes.corpo),
			signal: AbortSignal.timeout(15000)
		});
		if (resposta.status === 204) return { ok: true, dados: undefined as T };
		const corpo = (await resposta.json().catch(() => null)) as unknown;
		if (resposta.ok) return { ok: true, dados: corpo as T };
		return { ok: false, status: resposta.status, mensagem: mensagemDeErro(corpo) };
	} catch {
		return { ok: false, status: 503, mensagem: 'O serviço de contas está indisponível.' };
	}
}

/** Extrai a mensagem da API (texto ou lista de erros de validação). */
export function mensagemDeErro(corpo: unknown): string {
	if (corpo && typeof corpo === 'object' && 'detail' in corpo) {
		const detalhe = corpo.detail;
		if (typeof detalhe === 'string') return detalhe;
		if (Array.isArray(detalhe)) return 'Confira os campos e tente de novo.';
	}
	return 'Algo deu errado. Tente de novo.';
}

const opcoesCookie = (maxAge: number) =>
	({ path: '/', httpOnly: true, sameSite: 'lax', secure: !dev, maxAge }) as const;

export function gravarSessao(cookies: Cookies, token: string) {
	cookies.delete(COOKIE_DESAFIO, { path: '/' });
	cookies.set(COOKIE_SESSAO, token, opcoesCookie(SETE_DIAS));
}

export function gravarDesafio(cookies: Cookies, token: string) {
	cookies.set(COOKIE_DESAFIO, token, opcoesCookie(CINCO_MINUTOS));
}

export function apagarSessao(cookies: Cookies) {
	cookies.delete(COOKIE_SESSAO, { path: '/' });
	cookies.delete(COOKIE_DESAFIO, { path: '/' });
}

/** Lê e valida o formulário de senha: iguais e dentro dos limites da API. */
export function conferirSenhas(senha: string, confirmacao: string): string | null {
	if (senha !== confirmacao) return 'As senhas não conferem.';
	if (senha.length < 15) return 'A senha precisa ter pelo menos 15 caracteres.';
	if (senha.length > 128) return 'A senha pode ter no máximo 128 caracteres.';
	return null;
}

export const texto = (dados: FormData, campo: string) => {
	const valor = dados.get(campo);
	return typeof valor === 'string' ? valor : '';
};

// ------------------------------------------------ Google e GitHub (ADR 0009)

export const COOKIE_OAUTH = 'pp_oauth';
export const PROVEDORES = ['google', 'github'] as const;
export type NomeProvedor = (typeof PROVEDORES)[number];
export type ProvedorOAuth = { nome: NomeProvedor; rotulo: string };
export type VinculoOAuth = {
	provedor: NomeProvedor;
	rotulo: string;
	email: string | null;
	criado_em: string;
};
const DEZ_MINUTOS = 60 * 10;
const CAMINHO_OAUTH = '/entrar/oauth';

export const provedorValido = (valor: string): valor is NomeProvedor =>
	(PROVEDORES as readonly string[]).includes(valor);

/** Provedores configurados no servidor. Sem configuração (ou com a API fora), lista vazia. */
export async function listarProvedores(fetchFn: typeof fetch): Promise<ProvedorOAuth[]> {
	const resposta = await chamar<ProvedorOAuth[]>(fetchFn, 'GET', '/oauth/provedores');
	return resposta.ok ? resposta.dados : [];
}

/** Liga o pedido a este navegador: o retorno só vale com o mesmo `state` deste cookie. */
export function gravarPedidoOAuth(cookies: Cookies, provedor: NomeProvedor, estado: string) {
	cookies.set(COOKIE_OAUTH, `${provedor}.${estado}`, {
		...opcoesCookie(DEZ_MINUTOS),
		path: CAMINHO_OAUTH
	});
}

/** Lê e apaga o pedido. Devolve o `state` guardado, se for do mesmo provedor. */
export function consumirPedidoOAuth(cookies: Cookies, provedor: NomeProvedor): string | null {
	const valor = cookies.get(COOKIE_OAUTH);
	cookies.delete(COOKIE_OAUTH, { path: CAMINHO_OAUTH });
	if (!valor) return null;
	const separador = valor.indexOf('.');
	if (separador < 0 || valor.slice(0, separador) !== provedor) return null;
	return valor.slice(separador + 1) || null;
}

// Em produção, o site só redireciona para o Google e o GitHub. Em desenvolvimento,
// também para o simulador local (PANPAN_OAUTH_SIMULADO_URL na API).
const ORIGENS_PROVEDORES = ['https://accounts.google.com', 'https://github.com'];

export function irParaProvedor(url: string): never {
	redirect(303, url, { external: dev ? true : ORIGENS_PROVEDORES });
}

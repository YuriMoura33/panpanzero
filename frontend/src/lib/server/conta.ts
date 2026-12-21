// Conta: chamadas à API /v1/conta e cookies de sessão.
// O token da sessão fica só num cookie HttpOnly; o JavaScript do navegador nunca o lê.

import type { Cookies } from '@sveltejs/kit';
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

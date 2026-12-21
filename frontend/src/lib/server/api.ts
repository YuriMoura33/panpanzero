// Acesso à API do Pan-Pan Zero a partir do servidor do frontend.
// O navegador nunca fala direto com a API: isso evita CORS e esconde a rede interna.

import type { ResultadoAnalise } from '../analise-email';
import type { ResultadoIndicador } from '../analise-indicador';
import type { Missao, PaginaVulnerabilidades, ResumoPainel } from '../painel';

export const API_URL = process.env.PANPAN_API_URL ?? 'http://localhost:8000';

export type ApiHealth = { estado: 'ok'; versao: string } | { estado: 'fora' };

export async function getApiHealth(fetchFn: typeof fetch = fetch): Promise<ApiHealth> {
	try {
		const resposta = await fetchFn(`${API_URL}/health`, { signal: AbortSignal.timeout(3000) });
		if (!resposta.ok) return { estado: 'fora' };
		const corpo = (await resposta.json()) as { version?: unknown };
		return { estado: 'ok', versao: typeof corpo.version === 'string' ? corpo.version : '?' };
	} catch {
		return { estado: 'fora' };
	}
}

export type RespostaAnalise =
	{ ok: true; resultado: ResultadoAnalise } | { ok: false; status: number; mensagem: string };

/** Envia o e-mail para a API analisar. O conteúdo não é gravado em lugar nenhum. */
export async function analisarEmail(
	fetchFn: typeof fetch,
	arquivo: File
): Promise<RespostaAnalise> {
	const corpo = new FormData();
	corpo.append('arquivo', arquivo, arquivo.name);
	try {
		const resposta = await fetchFn(`${API_URL}/v1/analise/email`, {
			method: 'POST',
			body: corpo,
			signal: AbortSignal.timeout(30000)
		});
		if (resposta.ok) return { ok: true, resultado: (await resposta.json()) as ResultadoAnalise };
		const erro = (await resposta.json().catch(() => ({}))) as { detail?: unknown };
		const mensagem =
			typeof erro.detail === 'string' ? erro.detail : 'Não foi possível analisar o arquivo.';
		return { ok: false, status: resposta.status === 413 ? 413 : 400, mensagem };
	} catch {
		return { ok: false, status: 502, mensagem: 'O serviço de análise está indisponível.' };
	}
}

export type RespostaIndicador =
	{ ok: true; resultado: ResultadoIndicador } | { ok: false; status: number; mensagem: string };

/**
 * Consulta um indicador. Sem token, só nas fontes de uso público. Com o token do dono,
 * no modo pessoal, que inclui as fontes de uso só pessoal (ADR 0010).
 */
export async function analisarIndicador(
	fetchFn: typeof fetch,
	valor: string,
	token: string | null = null
): Promise<RespostaIndicador> {
	const caminho = token ? '/v1/conta/analise/indicador' : '/v1/analise/indicador';
	const url = `${API_URL}${caminho}?valor=${encodeURIComponent(valor)}`;
	const headers: Record<string, string> = token ? { authorization: `Bearer ${token}` } : {};
	try {
		const resposta = await fetchFn(url, { headers, signal: AbortSignal.timeout(30000) });
		if (resposta.ok) return { ok: true, resultado: (await resposta.json()) as ResultadoIndicador };
		const erro = (await resposta.json().catch(() => ({}))) as { detail?: unknown };
		const mensagem =
			typeof erro.detail === 'string' ? erro.detail : 'Não foi possível consultar o indicador.';
		return { ok: false, status: 400, mensagem };
	} catch {
		return { ok: false, status: 502, mensagem: 'O serviço de consulta está indisponível.' };
	}
}

/** Busca JSON na API; devolve null se a API estiver fora ou responder com erro. */
async function buscarJson<T>(fetchFn: typeof fetch, caminho: string): Promise<T | null> {
	try {
		const resposta = await fetchFn(`${API_URL}${caminho}`, { signal: AbortSignal.timeout(15000) });
		return resposta.ok ? ((await resposta.json()) as T) : null;
	} catch {
		return null;
	}
}

export const obterResumoPainel = (fetchFn: typeof fetch, missao: Missao) =>
	buscarJson<ResumoPainel>(fetchFn, `/v1/painel/resumo?missao=${missao}`);

export const listarExploradas = (fetchFn: typeof fetch, params: URLSearchParams) =>
	buscarJson<PaginaVulnerabilidades>(fetchFn, `/v1/vulnerabilidades/exploradas?${params}`);

/** Repassa o CSV da API ao navegador, sem guardar nada. */
export async function exportarExploradasCsv(
	fetchFn: typeof fetch,
	params: URLSearchParams
): Promise<Response> {
	try {
		const resposta = await fetchFn(`${API_URL}/v1/vulnerabilidades/exploradas.csv?${params}`, {
			signal: AbortSignal.timeout(30000)
		});
		if (!resposta.ok) return new Response('Exportação indisponível.', { status: 502 });
		return new Response(resposta.body, {
			headers: {
				'content-type': 'text/csv; charset=utf-8',
				'content-disposition': 'attachment; filename="cisa-kev-panpanzero.csv"'
			}
		});
	} catch {
		return new Response('Exportação indisponível.', { status: 502 });
	}
}

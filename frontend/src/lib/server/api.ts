// Acesso à API do Pan-Pan Zero a partir do servidor do frontend.
// O navegador nunca fala direto com a API: isso evita CORS e esconde a rede interna.

const API_URL = process.env.PANPAN_API_URL ?? 'http://localhost:8000';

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

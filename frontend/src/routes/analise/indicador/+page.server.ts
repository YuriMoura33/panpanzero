import { analisarIndicador } from '../../../lib/server/api';
import type { PageServerLoad } from './$types';

// O indicador vai na URL (?valor=) para a consulta poder ser compartilhada e repetida.
// Ele não é gravado em lugar nenhum.
// Modo pessoal (ADR 0010): para o dono logado, com 2FA, a consulta inclui as fontes de uso
// só pessoal, com as chaves dele. Quem recebe o link compartilhado vê só as fontes públicas.
export const load: PageServerLoad = async ({ url, fetch, locals, setHeaders }) => {
	const valor = url.searchParams.get('valor')?.trim() ?? '';
	const usuario = locals.usuario;
	const pessoal = usuario?.papel === 'dono' && !usuario.precisa_ativar_2fa && !!locals.token;
	if (!valor) return { valor, pessoal, resultado: null, erro: null };
	if (pessoal) setHeaders({ 'cache-control': 'no-store' });
	const resposta = await analisarIndicador(fetch, valor, pessoal ? locals.token : null);
	return resposta.ok
		? { valor, pessoal, resultado: resposta.resultado, erro: null }
		: { valor, pessoal, resultado: null, erro: resposta.mensagem };
};

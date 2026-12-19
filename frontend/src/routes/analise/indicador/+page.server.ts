import { analisarIndicador } from '../../../lib/server/api';
import type { PageServerLoad } from './$types';

// O indicador vai na URL (?valor=) para a consulta poder ser compartilhada e repetida.
// Ele não é gravado em lugar nenhum.
export const load: PageServerLoad = async ({ url, fetch }) => {
	const valor = url.searchParams.get('valor')?.trim() ?? '';
	if (!valor) return { valor, resultado: null, erro: null };
	const resposta = await analisarIndicador(fetch, valor);
	return resposta.ok
		? { valor, resultado: resposta.resultado, erro: null }
		: { valor, resultado: null, erro: resposta.mensagem };
};

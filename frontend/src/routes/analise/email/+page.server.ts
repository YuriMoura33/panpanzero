import { fail } from '@sveltejs/kit';
import { validarArquivo } from '../../../lib/analise-email';
import { analisarEmail } from '../../../lib/server/api';
import type { Actions } from './$types';

// Privacidade: o arquivo só passa por aqui a caminho da API; nada é gravado nem registrado em log.
export const actions = {
	default: async ({ request, fetch }) => {
		const dados = await request.formData();
		const arquivo = dados.get('arquivo');
		if (!(arquivo instanceof File) || arquivo.name === '') {
			return fail(400, { erro: 'Escolha um arquivo .eml.' });
		}
		const problema = validarArquivo(arquivo.name, arquivo.size);
		if (problema) return fail(400, { erro: problema });

		const resposta = await analisarEmail(fetch, arquivo);
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem });
		return { resultado: resposta.resultado, nomeArquivo: arquivo.name };
	}
} satisfies Actions;

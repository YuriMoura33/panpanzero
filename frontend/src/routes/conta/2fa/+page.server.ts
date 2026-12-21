import { fail, redirect } from '@sveltejs/kit';
import { chamar, texto } from '../../../lib/server/conta';
import type { Actions, PageServerLoad } from './$types';

type Inicio = { segredo: string; uri: string; qr_data_uri: string };

export const load: PageServerLoad = ({ locals }) => {
	if (!locals.usuario) redirect(303, '/entrar');
	return { usuario: locals.usuario };
};

export const actions = {
	iniciar: async ({ locals, fetch }) => {
		const resposta = await chamar<Inicio>(fetch, 'POST', '/2fa/iniciar', { token: locals.token });
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem });
		// O QR chega como imagem (data URI): nenhum HTML de fora é inserido na página.
		const qr = resposta.dados.qr_data_uri;
		if (!qr.startsWith('data:image/svg+xml')) return fail(502, { erro: 'QR code inválido.' });
		return { etapa: 'ler' as const, qr, segredo: resposta.dados.segredo };
	},
	confirmar: async ({ request, locals, fetch }) => {
		const codigo = texto(await request.formData(), 'codigo');
		const resposta = await chamar<{ codigos_recuperacao: string[] }>(
			fetch,
			'POST',
			'/2fa/confirmar',
			{
				token: locals.token,
				corpo: { codigo }
			}
		);
		if (!resposta.ok)
			return fail(resposta.status, { erro: resposta.mensagem, etapa: 'ler' as const });
		return { etapa: 'pronto' as const, codigos: resposta.dados.codigos_recuperacao };
	}
} satisfies Actions;

import { fail, redirect } from '@sveltejs/kit';
import { apagarSessao, chamar, conferirSenhas, texto } from '../../lib/server/conta';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = ({ locals }) => {
	if (!locals.usuario) redirect(303, '/entrar');
	if (locals.usuario.precisa_ativar_2fa) redirect(303, '/conta/2fa');
	return { usuario: locals.usuario };
};

export const actions = {
	preferencias: async ({ request, locals, fetch }) => {
		const missao = texto(await request.formData(), 'missao');
		const resposta = await chamar(fetch, 'PUT', '/preferencias', {
			token: locals.token,
			corpo: { missao }
		});
		if (!resposta.ok)
			return fail(resposta.status, { secao: 'preferencias', erro: resposta.mensagem });
		return { secao: 'preferencias', ok: 'Perfil salvo.' };
	},
	senha: async ({ request, locals, fetch }) => {
		const dados = await request.formData();
		const nova = texto(dados, 'senha_nova');
		const problema = conferirSenhas(nova, texto(dados, 'confirmacao'));
		if (problema) return fail(400, { secao: 'senha', erro: problema });
		const resposta = await chamar(fetch, 'POST', '/senha', {
			token: locals.token,
			corpo: { senha_atual: texto(dados, 'senha_atual'), senha_nova: nova }
		});
		if (!resposta.ok) return fail(resposta.status, { secao: 'senha', erro: resposta.mensagem });
		return { secao: 'senha', ok: 'Senha trocada. As outras sessões foram encerradas.' };
	},
	codigos: async ({ request, locals, fetch }) => {
		const dados = await request.formData();
		const resposta = await chamar<{ codigos_recuperacao: string[] }>(
			fetch,
			'POST',
			'/2fa/codigos',
			{
				token: locals.token,
				corpo: { senha: texto(dados, 'senha'), codigo: texto(dados, 'codigo') || null }
			}
		);
		if (!resposta.ok) return fail(resposta.status, { secao: 'codigos', erro: resposta.mensagem });
		return { secao: 'codigos', codigos: resposta.dados.codigos_recuperacao };
	},
	excluir: async ({ request, locals, fetch, cookies }) => {
		const dados = await request.formData();
		if (texto(dados, 'confirmo') !== 'EXCLUIR') {
			return fail(400, { secao: 'excluir', erro: 'Digite EXCLUIR para confirmar.' });
		}
		const resposta = await chamar(fetch, 'POST', '/excluir', {
			token: locals.token,
			corpo: { senha: texto(dados, 'senha'), codigo: texto(dados, 'codigo') || null }
		});
		if (!resposta.ok) return fail(resposta.status, { secao: 'excluir', erro: resposta.mensagem });
		apagarSessao(cookies);
		redirect(303, '/?conta=excluida');
	}
} satisfies Actions;

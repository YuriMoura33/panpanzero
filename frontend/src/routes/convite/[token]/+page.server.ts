import { fail, redirect } from '@sveltejs/kit';
import { chamar, conferirSenhas, gravarSessao, texto } from '../../../lib/server/conta';
import type { Actions, PageServerLoad } from './$types';

type Convite = {
	email: string;
	tipo: 'cadastro' | 'redefinicao';
	papel: 'dono' | 'membro';
	expira_em: string;
};

export const load: PageServerLoad = async ({ params, fetch }) => {
	const resposta = await chamar<Convite>(
		fetch,
		'GET',
		`/convites/${encodeURIComponent(params.token)}`
	);
	return { convite: resposta.ok ? resposta.dados : null };
};

export const actions = {
	default: async ({ params, request, fetch, cookies }) => {
		const dados = await request.formData();
		const senha = texto(dados, 'senha');
		const problema = conferirSenhas(senha, texto(dados, 'confirmacao'));
		const nome = texto(dados, 'nome');
		if (problema) return fail(400, { erro: problema, nome });
		const resposta = await chamar<{ token: string }>(
			fetch,
			'POST',
			`/convites/${encodeURIComponent(params.token)}`,
			{ corpo: { nome, senha } }
		);
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem, nome });
		gravarSessao(cookies, resposta.dados.token);
		redirect(303, '/conta');
	}
} satisfies Actions;

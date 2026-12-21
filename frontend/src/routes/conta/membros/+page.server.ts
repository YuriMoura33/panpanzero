import { fail, redirect } from '@sveltejs/kit';
import { chamar, texto } from '../../../lib/server/conta';
import type { Actions, PageServerLoad } from './$types';

type Membro = {
	email: string;
	nome: string;
	papel: 'dono' | 'membro';
	totp_ativo: boolean;
	criado_em: string;
	ultimo_acesso_em: string | null;
};
type Link = { caminho: string; email: string; expira_em: string; email_enviado?: boolean };

export const load: PageServerLoad = async ({ locals, fetch }) => {
	if (!locals.usuario) redirect(303, '/entrar');
	if (locals.usuario.papel !== 'dono') redirect(303, '/conta');
	const resposta = await chamar<Membro[]>(fetch, 'GET', '/membros', { token: locals.token });
	if (!resposta.ok) redirect(303, '/conta');
	return { membros: resposta.dados, eu: locals.usuario.email };
};

function comLink(origem: string, link: Link, acao: string) {
	return {
		acao,
		email: link.email,
		expira_em: link.expira_em,
		url: `${origem}${link.caminho}`,
		enviado: link.email_enviado === true
	};
}

export const actions = {
	convidar: async ({ request, locals, fetch, url }) => {
		const dados = await request.formData();
		const resposta = await chamar<Link>(fetch, 'POST', '/convites', {
			token: locals.token,
			corpo: { email: texto(dados, 'email'), papel: texto(dados, 'papel') || 'membro' }
		});
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem });
		return comLink(url.origin, resposta.dados, 'convite');
	},
	redefinir: async ({ request, locals, fetch, url }) => {
		const resposta = await chamar<Link>(fetch, 'POST', '/membros/redefinir', {
			token: locals.token,
			corpo: { email: texto(await request.formData(), 'email') }
		});
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem });
		return comLink(url.origin, resposta.dados, 'redefinição');
	},
	remover: async ({ request, locals, fetch }) => {
		const email = texto(await request.formData(), 'email');
		const resposta = await chamar(fetch, 'POST', '/membros/remover', {
			token: locals.token,
			corpo: { email }
		});
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem });
		return { removido: email };
	}
} satisfies Actions;

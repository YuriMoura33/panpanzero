import { fail, redirect } from '@sveltejs/kit';
import {
	COOKIE_DESAFIO,
	chamar,
	gravarDesafio,
	gravarPedidoOAuth,
	irParaProvedor,
	gravarSessao,
	listarProvedores,
	provedorValido,
	texto
} from '../../lib/server/conta';
import type { Actions, PageServerLoad } from './$types';

type Sessao = { estado: 'ativa' | 'pendente_2fa'; token: string };

export const load: PageServerLoad = async ({ locals, cookies, fetch }) => {
	if (locals.usuario) redirect(303, '/conta');
	return {
		etapa: cookies.get(COOKIE_DESAFIO) ? ('codigo' as const) : ('senha' as const),
		provedores: await listarProvedores(fetch)
	};
};

export const actions = {
	senha: async ({ request, fetch, cookies }) => {
		const dados = await request.formData();
		const email = texto(dados, 'email').trim();
		const resposta = await chamar<Sessao>(fetch, 'POST', '/entrar', {
			corpo: { email, senha: texto(dados, 'senha') }
		});
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem, email });
		if (resposta.dados.estado === 'pendente_2fa') {
			gravarDesafio(cookies, resposta.dados.token);
			return { etapa: 'codigo' as const };
		}
		gravarSessao(cookies, resposta.dados.token);
		redirect(303, '/conta');
	},
	codigo: async ({ request, fetch, cookies }) => {
		const desafio = cookies.get(COOKIE_DESAFIO);
		if (!desafio) return fail(401, { erro: 'O tempo para o código acabou. Entre de novo.' });
		const dados = await request.formData();
		const resposta = await chamar<Sessao>(fetch, 'POST', '/entrar/2fa', {
			token: desafio,
			corpo: { codigo: texto(dados, 'codigo') }
		});
		if (!resposta.ok) {
			if (resposta.status === 401 && resposta.mensagem.includes('tempo')) {
				cookies.delete(COOKIE_DESAFIO, { path: '/' });
			}
			return fail(resposta.status, { erro: resposta.mensagem, etapa: 'codigo' as const });
		}
		gravarSessao(cookies, resposta.dados.token);
		redirect(303, '/conta');
	},
	oauth: async ({ request, fetch, cookies }) => {
		const provedor = texto(await request.formData(), 'provedor');
		if (!provedorValido(provedor)) return fail(400, { erro: 'Provedor desconhecido.' });
		const resposta = await chamar<{ url: string; estado: string }>(
			fetch,
			'POST',
			`/oauth/${provedor}/entrar`
		);
		if (!resposta.ok) return fail(resposta.status, { erro: resposta.mensagem });
		gravarPedidoOAuth(cookies, provedor, resposta.dados.estado);
		irParaProvedor(resposta.dados.url);
	},
	recomecar: ({ cookies }) => {
		cookies.delete(COOKIE_DESAFIO, { path: '/' });
		return { etapa: 'senha' as const };
	}
} satisfies Actions;

import { fail, redirect } from '@sveltejs/kit';
import {
	apagarSessao,
	chamar,
	conferirSenhas,
	gravarPedidoOAuth,
	irParaProvedor,
	listarProvedores,
	provedorValido,
	texto,
	type VinculoOAuth
} from '../../lib/server/conta';
import type { Actions, PageServerLoad } from './$types';

type NiveisAlerta = 'mayday' | 'mayday_panpan' | null;

export const load: PageServerLoad = async ({ locals, fetch, url }) => {
	if (!locals.usuario) redirect(303, '/entrar');
	if (locals.usuario.precisa_ativar_2fa) redirect(303, '/conta/2fa');
	const [provedores, vinculos, alertas] = await Promise.all([
		listarProvedores(fetch),
		chamar<VinculoOAuth[]>(fetch, 'GET', '/oauth/vinculos', { token: locals.token }),
		chamar<{ niveis: NiveisAlerta; email_configurado: boolean }>(fetch, 'GET', '/alertas', {
			token: locals.token
		})
	]);
	const ligado = url.searchParams.get('ligado');
	return {
		usuario: locals.usuario,
		provedores,
		vinculos: vinculos.ok ? vinculos.dados : [],
		alertas: alertas.ok ? alertas.dados : { niveis: null, email_configurado: false },
		ligado: ligado && provedorValido(ligado) ? ligado : null
	};
};

export const actions = {
	alertas: async ({ request, locals, fetch }) => {
		const escolha = texto(await request.formData(), 'niveis');
		const niveis: NiveisAlerta =
			escolha === 'mayday' || escolha === 'mayday_panpan' ? escolha : null;
		const resposta = await chamar(fetch, 'PUT', '/alertas', {
			token: locals.token,
			corpo: { niveis }
		});
		if (!resposta.ok) return fail(resposta.status, { secao: 'alertas', erro: resposta.mensagem });
		return {
			secao: 'alertas',
			ok: niveis ? 'Inscrição salva.' : 'Você não vai mais receber alertas por e-mail.'
		};
	},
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
	ligar: async ({ request, locals, fetch, cookies }) => {
		const dados = await request.formData();
		const provedor = texto(dados, 'provedor');
		if (!provedorValido(provedor))
			return fail(400, { secao: 'ligar', erro: 'Provedor desconhecido.' });
		const resposta = await chamar<{ url: string; estado: string }>(
			fetch,
			'POST',
			`/oauth/${provedor}/vincular`,
			{
				token: locals.token,
				corpo: { senha: texto(dados, 'senha'), codigo: texto(dados, 'codigo') || null }
			}
		);
		if (!resposta.ok) return fail(resposta.status, { secao: 'ligar', erro: resposta.mensagem });
		gravarPedidoOAuth(cookies, provedor, resposta.dados.estado);
		irParaProvedor(resposta.dados.url);
	},
	desligar: async ({ request, locals, fetch }) => {
		const provedor = texto(await request.formData(), 'provedor');
		if (!provedorValido(provedor))
			return fail(400, { secao: 'ligar', erro: 'Provedor desconhecido.' });
		const resposta = await chamar(fetch, 'POST', `/oauth/${provedor}/desvincular`, {
			token: locals.token
		});
		if (!resposta.ok) return fail(resposta.status, { secao: 'ligar', erro: resposta.mensagem });
		return { secao: 'ligar', ok: 'Conta desligada.' };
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

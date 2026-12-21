// Retorno do Google ou do GitHub. Confere o `state` com o cookie deste navegador e
// pede à API para trocar o código pela identidade. O código nunca é guardado.
import { error, redirect } from '@sveltejs/kit';
import {
	chamar,
	consumirPedidoOAuth,
	gravarDesafio,
	gravarSessao,
	provedorValido
} from '../../../../../lib/server/conta';
import type { PageServerLoad } from './$types';

type Conclusao = {
	finalidade: 'entrar' | 'vincular';
	sessao: { estado: 'ativa' | 'pendente_2fa'; token: string } | null;
};

const EXPIROU = 'O pedido de login expirou ou é inválido. Tente de novo.';

export const load: PageServerLoad = async ({ params, url, cookies, fetch }) => {
	const provedor = params.provedor;
	if (!provedorValido(provedor)) error(404, 'Provedor desconhecido.');
	const guardado = consumirPedidoOAuth(cookies, provedor);
	if (url.searchParams.has('error')) {
		return { erro: 'O login foi cancelado ou recusado no provedor.' };
	}
	const estado = url.searchParams.get('state');
	const codigo = url.searchParams.get('code');
	if (!guardado || !estado || !codigo || guardado !== estado) return { erro: EXPIROU };

	const resposta = await chamar<Conclusao>(fetch, 'POST', `/oauth/${provedor}/concluir`, {
		corpo: { estado, codigo }
	});
	if (!resposta.ok) return { erro: resposta.mensagem };
	if (resposta.dados.finalidade === 'vincular') redirect(303, `/conta?ligado=${provedor}`);
	const sessao = resposta.dados.sessao;
	if (!sessao) return { erro: EXPIROU };
	if (sessao.estado === 'pendente_2fa') {
		gravarDesafio(cookies, sessao.token);
		redirect(303, '/entrar');
	}
	gravarSessao(cookies, sessao.token);
	redirect(303, '/conta');
};

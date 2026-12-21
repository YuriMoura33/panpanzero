import type { Handle } from '@sveltejs/kit/hooks';
import { COOKIE_SESSAO, apagarSessao, chamar, type Usuario } from './lib/server/conta';

// Identifica quem está logado a cada requisição, a partir do cookie de sessão.
export const handle: Handle = async ({ event, resolve }) => {
	event.locals.usuario = null;
	event.locals.token = null;
	const token = event.cookies.get(COOKIE_SESSAO);
	if (token) {
		const resposta = await chamar<Usuario>(event.fetch, 'GET', '/eu', { token });
		if (resposta.ok) {
			event.locals.usuario = resposta.dados;
			event.locals.token = token;
		} else if (resposta.status === 401) {
			apagarSessao(event.cookies);
		}
	}
	const resposta = await resolve(event);
	const caminho = event.url.pathname;
	if (
		['/conta', '/convite', '/entrar', '/alertas'].some((prefixo) => caminho.startsWith(prefixo))
	) {
		// Páginas com dados pessoais ou links de uso único: não guardar em cache.
		resposta.headers.set('cache-control', 'no-store');
		resposta.headers.set('referrer-policy', 'no-referrer');
	}
	return resposta;
};

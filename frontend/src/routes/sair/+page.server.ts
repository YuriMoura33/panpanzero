import { redirect } from '@sveltejs/kit';
import { apagarSessao, chamar } from '../../lib/server/conta';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = () => redirect(303, '/');

export const actions = {
	default: async ({ locals, cookies, fetch }) => {
		if (locals.token) await chamar(fetch, 'POST', '/sair', { token: locals.token });
		apagarSessao(cookies);
		redirect(303, '/');
	}
} satisfies Actions;

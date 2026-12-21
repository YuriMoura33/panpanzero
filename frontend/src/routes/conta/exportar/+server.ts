import { error, redirect } from '@sveltejs/kit';
import { API_URL } from '../../../lib/server/api';
import type { RequestHandler } from './$types';

// Repassa o arquivo com os dados da conta (LGPD), sem guardar nada.
export const GET: RequestHandler = async ({ locals, fetch }) => {
	if (!locals.token) redirect(303, '/entrar');
	const resposta = await fetch(`${API_URL}/v1/conta/exportar`, {
		headers: { authorization: `Bearer ${locals.token}` },
		signal: AbortSignal.timeout(15000)
	});
	if (!resposta.ok) error(resposta.status, 'Não foi possível exportar os dados agora.');
	return new Response(resposta.body, {
		headers: {
			'content-type': 'application/json; charset=utf-8',
			'content-disposition': 'attachment; filename="panpanzero-meus-dados.json"',
			'cache-control': 'no-store'
		}
	});
};

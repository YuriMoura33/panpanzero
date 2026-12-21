import { missaoValida } from '../../lib/painel';
import { obterResumoPainel } from '../../lib/server/api';
import type { PageServerLoad } from './$types';

// Sem ?missao= na URL, vale o perfil salvo na conta (ou "medium").
export const load: PageServerLoad = async ({ url, fetch, locals }) => ({
	resumo: await obterResumoPainel(
		fetch,
		missaoValida(url.searchParams.get('missao') ?? locals.usuario?.preferencias.missao)
	)
});

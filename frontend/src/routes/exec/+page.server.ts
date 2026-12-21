import { missaoValida } from '../../lib/painel';
import { obterResumoPainel } from '../../lib/server/api';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ url, fetch }) => ({
	resumo: await obterResumoPainel(fetch, missaoValida(url.searchParams.get('missao')))
});

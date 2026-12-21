import { obterResumoPainel } from '../../lib/server/api';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch }) => ({
	resumo: await obterResumoPainel(fetch)
});

import { filtrosDe } from '../../lib/painel';
import { listarExploradas } from '../../lib/server/api';
import type { PageServerLoad } from './$types';

const POR_PAGINA = 50;

export const load: PageServerLoad = async ({ url, fetch }) => {
	const filtros = filtrosDe(url.searchParams);
	const pagina = Math.max(1, Number.parseInt(url.searchParams.get('pagina') ?? '1', 10) || 1);
	const consulta = new URLSearchParams(filtros);
	consulta.set('limite', String(POR_PAGINA));
	consulta.set('deslocamento', String((pagina - 1) * POR_PAGINA));
	return {
		filtros: Object.fromEntries(filtros),
		pagina,
		porPagina: POR_PAGINA,
		lista: await listarExploradas(fetch, consulta)
	};
};

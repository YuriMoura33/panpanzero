import { filtrosDe } from '../../../lib/painel';
import { exportarExploradasCsv } from '../../../lib/server/api';
import type { RequestHandler } from './$types';

export const GET: RequestHandler = ({ url, fetch }) =>
	exportarExploradasCsv(fetch, filtrosDe(url.searchParams));

import { getApiHealth } from '../lib/server/api';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch }) => {
	return { api: await getApiHealth(fetch) };
};

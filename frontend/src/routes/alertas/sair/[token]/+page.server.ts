import { API_URL } from '../../../../lib/server/api';
import type { Actions } from './$types';

// Descadastro manual dos alertas (ADR 0012). Abrir a página não descadastra: antivírus e
// visualizadores de e-mail abrem links sozinhos. Só o botão confirma. O hooks.server.ts
// marca a página como no-store e no-referrer: o token fica fora de cache e de Referer.
export const actions = {
	default: async ({ params, fetch }) => {
		try {
			const resposta = await fetch(
				`${API_URL}/v1/alertas/descadastro/${encodeURIComponent(params.token)}`,
				{ method: 'POST', signal: AbortSignal.timeout(15000) }
			);
			return { feito: resposta.ok };
		} catch {
			return { feito: false };
		}
	}
} satisfies Actions;

import type { Cookies } from '@sveltejs/kit';
import { describe, expect, it } from 'vitest';
import { consumirPedidoOAuth, gravarPedidoOAuth, provedorValido } from './conta';

function cookiesFalsos() {
	const guardados = new Map<string, { valor: string; path?: string }>();
	const cookies = {
		get: (nome: string) => guardados.get(nome)?.valor,
		set: (nome: string, valor: string, opcoes: { path?: string }) => {
			guardados.set(nome, { valor, path: opcoes.path });
		},
		delete: (nome: string) => {
			guardados.delete(nome);
		}
	} as unknown as Cookies;
	return { cookies, guardados };
}

describe('pedido de login com provedor', () => {
	it('só aceita os provedores conhecidos', () => {
		expect(provedorValido('google')).toBe(true);
		expect(provedorValido('github')).toBe(true);
		expect(provedorValido('facebook')).toBe(false);
	});

	it('guarda o state num cookie restrito ao retorno e o consome uma vez', () => {
		const { cookies, guardados } = cookiesFalsos();
		gravarPedidoOAuth(cookies, 'google', 'abc_123-XYZ');
		expect(guardados.get('pp_oauth')?.path).toBe('/entrar/oauth');
		expect(consumirPedidoOAuth(cookies, 'google')).toBe('abc_123-XYZ');
		expect(consumirPedidoOAuth(cookies, 'google')).toBeNull();
	});

	it('recusa o state de outro provedor', () => {
		const { cookies } = cookiesFalsos();
		gravarPedidoOAuth(cookies, 'github', 'abc');
		expect(consumirPedidoOAuth(cookies, 'google')).toBeNull();
	});
});

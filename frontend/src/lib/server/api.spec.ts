import { describe, expect, it } from 'vitest';
import { getApiHealth } from './api';

const respostaJson = (corpo: unknown, status = 200) =>
	new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });

describe('getApiHealth', () => {
	it('retorna a versão quando a API responde', async () => {
		const fetchFalso = (() => Promise.resolve(respostaJson({ version: '0.1.0' }))) as typeof fetch;
		expect(await getApiHealth(fetchFalso)).toEqual({ estado: 'ok', versao: '0.1.0' });
	});

	it('marca como fora quando a API responde com erro', async () => {
		const fetchFalso = (() => Promise.resolve(respostaJson({}, 503))) as typeof fetch;
		expect(await getApiHealth(fetchFalso)).toEqual({ estado: 'fora' });
	});

	it('marca como fora quando a conexão falha', async () => {
		const fetchFalso = (() => Promise.reject(new Error('ECONNREFUSED'))) as typeof fetch;
		expect(await getApiHealth(fetchFalso)).toEqual({ estado: 'fora' });
	});
});

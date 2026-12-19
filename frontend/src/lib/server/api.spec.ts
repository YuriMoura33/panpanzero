import { describe, expect, it, vi } from 'vitest';
import { analisarEmail, getApiHealth } from './api';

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

describe('analisarEmail', () => {
	const arquivo = new File(['From: a@b.example\n\ncorpo'], 'teste.eml');

	it('devolve o resultado quando a API responde', async () => {
		const fetchFn = vi.fn<typeof fetch>(() =>
			Promise.resolve(Response.json({ veredito: { classificacao: 'suspeito' } }))
		);
		const r = await analisarEmail(fetchFn, arquivo);
		expect(r.ok).toBe(true);
		expect(fetchFn).toHaveBeenCalledWith(
			expect.stringContaining('/v1/analise/email'),
			expect.objectContaining({ method: 'POST' })
		);
	});

	it('repassa a mensagem de erro da API', async () => {
		const fetchFn = vi.fn<typeof fetch>(() =>
			Promise.resolve(Response.json({ detail: 'Não parece um e-mail' }, { status: 422 }))
		);
		const r = await analisarEmail(fetchFn, arquivo);
		expect(r).toEqual({ ok: false, status: 400, mensagem: 'Não parece um e-mail' });
	});

	it('avisa quando a API está fora', async () => {
		const fetchFn = vi.fn<typeof fetch>(() => Promise.reject(new Error('ECONNREFUSED')));
		const r = await analisarEmail(fetchFn, arquivo);
		expect(r).toMatchObject({ ok: false, status: 502 });
	});
});

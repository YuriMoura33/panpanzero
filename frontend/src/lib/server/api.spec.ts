import { describe, expect, it, vi } from 'vitest';
import { analisarEmail, analisarIndicador, getApiHealth } from './api';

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

describe('analisarIndicador', () => {
	it('envia o valor codificado e devolve o resultado', async () => {
		const fetchFn = vi.fn<typeof fetch>(() =>
			Promise.resolve(Response.json({ veredito: { classificacao: 'exposto' } }))
		);
		const r = await analisarIndicador(fetchFn, 'https://a.example/?x=1');
		expect(r.ok).toBe(true);
		expect(fetchFn.mock.calls[0][0]).toContain(
			'/v1/analise/indicador?valor=https%3A%2F%2Fa.example%2F%3Fx%3D1'
		);
	});

	it('no modo pessoal usa a rota da conta e envia o token', async () => {
		const fetchFn = vi.fn<typeof fetch>(() =>
			Promise.resolve(Response.json({ veredito: { classificacao: 'malicioso' } }))
		);
		await analisarIndicador(fetchFn, '8.8.8.8', 'token-do-dono');
		const [url, opcoes] = fetchFn.mock.calls[0];
		expect(url).toContain('/v1/conta/analise/indicador?valor=8.8.8.8');
		expect((opcoes?.headers as Record<string, string>).authorization).toBe('Bearer token-do-dono');
	});

	it('sem token não envia cabeçalho de autorização', async () => {
		const fetchFn = vi.fn<typeof fetch>(() => Promise.resolve(Response.json({})));
		await analisarIndicador(fetchFn, '8.8.8.8');
		const [url, opcoes] = fetchFn.mock.calls[0];
		expect(url).not.toContain('/v1/conta/');
		expect(opcoes?.headers).toEqual({});
	});

	it('repassa a explicação quando o indicador é recusado', async () => {
		const fetchFn = vi.fn<typeof fetch>(() =>
			Promise.resolve(Response.json({ detail: 'IP privado' }, { status: 422 }))
		);
		expect(await analisarIndicador(fetchFn, '10.0.0.1')).toEqual({
			ok: false,
			status: 400,
			mensagem: 'IP privado'
		});
	});
});

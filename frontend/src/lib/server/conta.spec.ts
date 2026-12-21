import { describe, expect, it, vi } from 'vitest';
import { chamar, conferirSenhas, mensagemDeErro } from './conta';

describe('conferirSenhas', () => {
	it('exige as duas iguais e de 15 a 128 caracteres', () => {
		expect(conferirSenhas('a'.repeat(15), 'b'.repeat(15))).toMatch(/não conferem/);
		expect(conferirSenhas('curta', 'curta')).toMatch(/pelo menos 15/);
		expect(conferirSenhas('x'.repeat(129), 'x'.repeat(129))).toMatch(/no máximo 128/);
		expect(conferirSenhas('café forte antes do mayday', 'café forte antes do mayday')).toBeNull();
	});
});

describe('mensagemDeErro', () => {
	it('usa o texto da API e esconde detalhes de validação', () => {
		expect(mensagemDeErro({ detail: 'E-mail ou senha incorretos.' })).toBe(
			'E-mail ou senha incorretos.'
		);
		expect(mensagemDeErro({ detail: [{ loc: ['body'] }] })).toMatch(/Confira os campos/);
		expect(mensagemDeErro(null)).toMatch(/deu errado/);
	});
});

describe('chamar', () => {
	it('manda o token no cabeçalho e devolve o erro da API', async () => {
		const fetchFn = vi.fn(() =>
			Promise.resolve(
				Response.json({ detail: 'Sua sessão expirou. Entre de novo.' }, { status: 401 })
			)
		);
		const resposta = await chamar(fetchFn as unknown as typeof fetch, 'GET', '/eu', {
			token: 'abc'
		});
		expect(resposta).toEqual({
			ok: false,
			status: 401,
			mensagem: 'Sua sessão expirou. Entre de novo.'
		});
		const [, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
		expect((init.headers as Record<string, string>).authorization).toBe('Bearer abc');
	});

	it('trata a API fora do ar sem lançar', async () => {
		const fetchFn = vi.fn(() => Promise.reject(new Error('ECONNREFUSED')));
		const resposta = await chamar(fetchFn as unknown as typeof fetch, 'POST', '/sair');
		expect(resposta.ok).toBe(false);
	});
});

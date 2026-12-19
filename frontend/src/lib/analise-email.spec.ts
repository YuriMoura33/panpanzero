import { describe, expect, it } from 'vitest';
import { LIMITE_BYTES, estadoAutenticacao, formatarTamanho, validarArquivo } from './analise-email';

describe('validarArquivo', () => {
	it('aceita .eml dentro do limite, sem diferenciar maiúsculas', () => {
		expect(validarArquivo('mensagem.EML', 2048)).toBeNull();
	});

	it('explica que .msg do Outlook não é aceito', () => {
		expect(validarArquivo('mensagem.msg', 2048)).toContain('.msg');
	});

	it('recusa outros formatos, arquivo vazio e arquivo grande', () => {
		expect(validarArquivo('foto.png', 10)).toContain('.eml');
		expect(validarArquivo('vazio.eml', 0)).toContain('vazio');
		expect(validarArquivo('grande.eml', LIMITE_BYTES + 1)).toContain('10 MB');
	});
});

describe('estadoAutenticacao', () => {
	it('classifica os resultados de SPF, DKIM e DMARC', () => {
		expect(estadoAutenticacao('pass')).toBe('ok');
		expect(estadoAutenticacao('fail')).toBe('falha');
		expect(estadoAutenticacao('softfail')).toBe('falha');
		expect(estadoAutenticacao('none')).toBe('neutro');
		expect(estadoAutenticacao(null)).toBe('neutro');
	});
});

describe('formatarTamanho', () => {
	it('usa a unidade adequada', () => {
		expect(formatarTamanho(512)).toBe('512 B');
		expect(formatarTamanho(2048)).toBe('2.0 KB');
		expect(formatarTamanho(3 * 1024 * 1024)).toBe('3.0 MB');
	});
});

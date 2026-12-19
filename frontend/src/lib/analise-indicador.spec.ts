import { describe, expect, it } from 'vitest';
import { listaDe, sha256DoArquivo } from './analise-indicador';

describe('sha256DoArquivo', () => {
	it('calcula o hash no navegador', async () => {
		const hash = await sha256DoArquivo(new Blob(['abc']));
		expect(hash).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
	});
});

describe('listaDe', () => {
	it('devolve só textos e números de um campo de lista', () => {
		expect(listaDe({ portas: [443, 'x', null, { a: 1 }] }, 'portas')).toEqual(['443', 'x']);
		expect(listaDe({ portas: 'nao e lista' }, 'portas')).toEqual([]);
		expect(listaDe({}, 'ausente')).toEqual([]);
	});
});

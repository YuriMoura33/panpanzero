import { describe, expect, it } from 'vitest';
import {
	classeDecisao,
	filtrosDe,
	formatarData,
	marcasDoEixo,
	missaoValida,
	percentual,
	variacao
} from './painel';

describe('filtrosDe', () => {
	it('mantém só filtros conhecidos e preenchidos', () => {
		const p = filtrosDe(new URLSearchParams('busca=%20ivanti%20&x=1&fornecedor=&ransomware=true'));
		expect(p.toString()).toBe('busca=ivanti&ransomware=true');
	});
});

describe('formatação', () => {
	it('mostra a data sem deslocar o dia', () => {
		expect(formatarData('2026-12-14')).toBe('14/12/2026');
	});

	it('variação com sinal', () => {
		expect(variacao(5, 2)).toBe('+3');
		expect(variacao(2, 5)).toBe('−3');
		expect(variacao(4, 4)).toBe('igual');
	});

	it('percentual sem divisão por zero', () => {
		expect(percentual(1, 3)).toBe(33);
		expect(percentual(1, 0)).toBe(0);
	});
});

describe('marcasDoEixo', () => {
	it('usa passos redondos que cobrem o máximo', () => {
		expect(marcasDoEixo(17)).toEqual([0, 5, 10, 15, 20]);
		expect(marcasDoEixo(3)).toEqual([0, 1, 2, 3]);
		expect(marcasDoEixo(0)).toEqual([0]);
	});
});

describe('SSVC', () => {
	it('perfil inválido vira médio', () => {
		expect(missaoValida('high')).toBe('high');
		expect(missaoValida('maximo')).toBe('medium');
		expect(missaoValida(null)).toBe('medium');
	});

	it('classe CSS da decisão sem asterisco', () => {
		expect(classeDecisao('Track*')).toBe('track-mais');
		expect(classeDecisao('Act')).toBe('act');
	});

	it('mantém decisão e perfil nos filtros', () => {
		const p = filtrosDe(new URLSearchParams('decisao=Act&missao=high&pagina=2'));
		expect(p.toString()).toBe('decisao=Act&missao=high');
	});
});

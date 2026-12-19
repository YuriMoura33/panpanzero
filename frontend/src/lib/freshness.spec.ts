import { describe, expect, it } from 'vitest';
import { classifyFreshness, describeAge } from './freshness';

const agora = new Date('2026-12-19T12:00:00Z');
const antes = (ms: number) => new Date(agora.getTime() - ms);
const MIN = 60_000;
const H = 60 * MIN;

describe('describeAge', () => {
	it('descreve idades curtas e longas em português', () => {
		expect(describeAge(antes(10_000), agora)).toBe('agora há pouco');
		expect(describeAge(antes(5 * MIN), agora)).toBe('há 5 min');
		expect(describeAge(antes(3 * H), agora)).toBe('há 3 h');
		expect(describeAge(antes(24 * H), agora)).toBe('há 1 dia');
		expect(describeAge(antes(72 * H), agora)).toBe('há 3 dias');
	});

	it('não mostra idade negativa para datas no futuro', () => {
		expect(describeAge(new Date(agora.getTime() + H), agora)).toBe('agora há pouco');
	});
});

describe('classifyFreshness', () => {
	it('classifica pelo múltiplo da frequência esperada', () => {
		expect(classifyFreshness(antes(1 * H), H, agora)).toBe('fresco');
		expect(classifyFreshness(antes(2 * H), H, agora)).toBe('envelhecendo');
		expect(classifyFreshness(antes(4 * H), H, agora)).toBe('vencido');
	});

	it('rejeita frequência inválida', () => {
		expect(() => classifyFreshness(agora, 0, agora)).toThrow(RangeError);
	});
});

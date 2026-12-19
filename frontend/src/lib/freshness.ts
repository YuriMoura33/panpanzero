/**
 * Descreve há quanto tempo um dado foi coletado. Todo número exibido no Pan-Pan Zero
 * mostra o próprio frescor, para que quem decide saiba o quanto confiar nele.
 */
export type Freshness = 'fresco' | 'envelhecendo' | 'vencido';

const MINUTO = 60_000;
const HORA = 60 * MINUTO;
const DIA = 24 * HORA;

export function describeAge(coletadoEm: Date, agora: Date = new Date()): string {
	const diff = Math.max(0, agora.getTime() - coletadoEm.getTime());
	if (diff < MINUTO) return 'agora há pouco';
	if (diff < HORA) return `há ${Math.floor(diff / MINUTO)} min`;
	if (diff < DIA) return `há ${Math.floor(diff / HORA)} h`;
	const dias = Math.floor(diff / DIA);
	return dias === 1 ? 'há 1 dia' : `há ${dias} dias`;
}

/**
 * Classifica o frescor em relação à frequência esperada de atualização da fonte.
 * Até 1,5x a frequência: fresco. Até 3x: envelhecendo. Acima disso: vencido.
 */
export function classifyFreshness(
	coletadoEm: Date,
	frequenciaEsperadaMs: number,
	agora: Date = new Date()
): Freshness {
	if (frequenciaEsperadaMs <= 0) throw new RangeError('frequência esperada deve ser positiva');
	const razao = (agora.getTime() - coletadoEm.getTime()) / frequenciaEsperadaMs;
	if (razao <= 1.5) return 'fresco';
	if (razao <= 3) return 'envelhecendo';
	return 'vencido';
}

// Tipos e formatação das visões executiva e técnica (espelham /v1/painel e /v1/vulnerabilidades).

export type NivelCartao = 'rotina' | 'panpan' | 'mayday';

export type Cartao = {
	nivel: NivelCartao;
	titulo: string;
	o_que_mudou: string;
	por_que_importa: string;
	o_que_fazer: string;
	evidencias: string[];
	filtro: Record<string, string>;
};

export type Semana = { inicio: string; total: number; ransomware: number };
export type FornecedorContagem = { fornecedor: string; total: number; ransomware: number };

export type ResumoPainel = {
	referencia: string;
	atualizado_em: string | null;
	total_catalogo: number;
	ultimos_7: number;
	anteriores_7: number;
	ultimos_30: number;
	ransomware_30: number;
	media_semanal: number;
	semanas: Semana[];
	fornecedores_30: FornecedorContagem[];
	cartoes: Cartao[];
};

export type Vulnerabilidade = {
	cve_id: string;
	fornecedor: string;
	produto: string;
	nome: string;
	descricao: string;
	acao_requerida: string;
	data_inclusao: string;
	prazo: string;
	uso_ransomware_conhecido: boolean | null;
};

export type PaginaVulnerabilidades = {
	total: number;
	limite: number;
	deslocamento: number;
	atribuicao: { fonte: string; texto: string; licenca: string; licenca_url: string };
	itens: Vulnerabilidade[];
};

export const ROTULO_NIVEL: Record<NivelCartao, string> = {
	rotina: 'Rotina',
	panpan: 'Pan-Pan',
	mayday: 'Mayday'
};

/** Filtros aceitos pela visão técnica e repassados à API. */
export const FILTROS = ['busca', 'fornecedor', 'desde', 'ate', 'ransomware'] as const;

/** Copia só os filtros conhecidos e não vazios de uma URL. */
export function filtrosDe(params: URLSearchParams): URLSearchParams {
	const saida = new URLSearchParams();
	for (const nome of FILTROS) {
		const valor = params.get(nome)?.trim();
		if (valor) saida.set(nome, valor);
	}
	return saida;
}

const DATA = new Intl.DateTimeFormat('pt-BR', { timeZone: 'UTC' });
const DATA_CURTA = new Intl.DateTimeFormat('pt-BR', {
	day: '2-digit',
	month: 'short',
	timeZone: 'UTC'
});
const DATA_HORA = new Intl.DateTimeFormat('pt-BR', {
	dateStyle: 'short',
	timeStyle: 'short',
	timeZone: 'America/Sao_Paulo'
});

/** "2026-12-14" -> "14/12/2026" (datas do KEV não têm fuso: lidas como UTC). */
export const formatarData = (iso: string) => DATA.format(new Date(`${iso}T00:00:00Z`));
export const formatarDataCurta = (iso: string) =>
	DATA_CURTA.format(new Date(`${iso}T00:00:00Z`)).replace('.', '');
export const formatarDataHora = (iso: string) => DATA_HORA.format(new Date(iso));

/** Variação em relação ao período anterior, com sinal: "+3", "−2", "igual". */
export function variacao(atual: number, anterior: number): string {
	const diferenca = atual - anterior;
	if (diferenca === 0) return 'igual';
	return diferenca > 0 ? `+${diferenca}` : `−${Math.abs(diferenca)}`;
}

/** Percentual inteiro, sem divisão por zero. */
export function percentual(parte: number, total: number): number {
	return total > 0 ? Math.round((parte / total) * 100) : 0;
}

/** Marcas "redondas" para o eixo: 0, 5, 10… até cobrir o máximo. */
export function marcasDoEixo(maximo: number, quantidade = 4): number[] {
	if (maximo <= 0) return [0];
	const passoBruto = maximo / quantidade;
	const magnitude = 10 ** Math.floor(Math.log10(passoBruto));
	const passo = [1, 2, 5, 10].map((m) => m * magnitude).find((p) => p >= passoBruto) ?? passoBruto;
	const marcas: number[] = [];
	for (let v = 0; v < maximo + passo; v += passo) marcas.push(Math.round(v * 1000) / 1000);
	return marcas;
}

/** Data ISO `dias` antes de `referencia` (ISO) ou de hoje, em UTC. */
export function diasAntes(dias: number, referencia?: string): string {
	const d = referencia ? new Date(`${referencia}T00:00:00Z`) : new Date();
	d.setUTCDate(d.getUTCDate() - dias);
	return d.toISOString().slice(0, 10);
}

/** Query string com os filtros e, opcionalmente, a página (a 1 não aparece na URL). */
export function consultaCom(filtros: Record<string, string>, pagina = 1): string {
	const p = new URLSearchParams(filtros);
	if (pagina > 1) p.set('pagina', String(pagina));
	return p.toString();
}

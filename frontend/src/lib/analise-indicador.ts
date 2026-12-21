// Tipos e regras de apresentação da consulta de indicadores (espelham /v1/analise/indicador).

export type TipoIndicador = 'ip' | 'dominio' | 'url' | 'md5' | 'sha1' | 'sha256';
export type Avaliacao =
	'malicioso' | 'suspeito' | 'exposicao' | 'sem_sinais' | 'sem_registro' | 'erro';
export type ClassificacaoIndicador =
	'malicioso' | 'suspeito' | 'exposto' | 'sem_registros' | 'nao_verificado';

export type ResultadoFonte = {
	fonte_id: string;
	fonte_nome: string;
	avaliacao: Avaliacao;
	resumo: string;
	sinais: string[];
	dados: Record<string, unknown>;
	detalhes: { rotulo: string; valor: string }[];
	link: string | null;
	consultado_em: string;
};

export type ResultadoIndicador = {
	indicador: { tipo: TipoIndicador; valor: string };
	veredito: { classificacao: ClassificacaoIndicador; resumo: string };
	resultados: ResultadoFonte[];
	cves_exploradas: { cve_id: string; nome: string; uso_ransomware_conhecido: boolean | null }[];
	fontes_nao_consultadas: { nome: string; motivo: string }[];
	limitacoes: string[];
};

export const ROTULO_TIPO: Record<TipoIndicador, string> = {
	ip: 'Endereço IP',
	dominio: 'Domínio',
	url: 'URL',
	md5: 'Hash MD5',
	sha1: 'Hash SHA-1',
	sha256: 'Hash SHA-256'
};

export const ROTULO_CLASSIFICACAO_INDICADOR: Record<ClassificacaoIndicador, string> = {
	malicioso: 'Malicioso',
	suspeito: 'Suspeito',
	exposto: 'Exposto',
	sem_registros: 'Sem registros de risco',
	nao_verificado: 'Não verificado'
};

export const ROTULO_AVALIACAO: Record<Avaliacao, string> = {
	malicioso: 'Malicioso',
	suspeito: 'Suspeito',
	exposicao: 'Exposição',
	sem_sinais: 'Sem sinais',
	sem_registro: 'Sem registro',
	erro: 'Indisponível'
};

/** Lista de textos de um campo de `dados` vindo da fonte (ignora o que não for texto ou número). */
export function listaDe(dados: Record<string, unknown>, campo: string): string[] {
	const valor = dados[campo];
	if (!Array.isArray(valor)) return [];
	return valor.filter((v) => typeof v === 'string' || typeof v === 'number').map(String);
}

/** SHA-256 de um arquivo, calculado no navegador: o arquivo nunca é enviado. */
export async function sha256DoArquivo(arquivo: Blob): Promise<string> {
	const digest = await crypto.subtle.digest('SHA-256', await arquivo.arrayBuffer());
	return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export const LIMITE_HASH_BYTES = 200 * 1024 * 1024;

// Tipos e regras de apresentação da análise de e-mail (espelham a API /v1/analise/email).

export const LIMITE_BYTES = 10 * 1024 * 1024;

export type Severidade = 'alta' | 'media' | 'baixa' | 'info';
export type Classificacao = 'provavelmente_malicioso' | 'suspeito' | 'sem_sinais_fortes';

export type Sinal = { codigo: string; severidade: Severidade; titulo: string; detalhe: string };

export type ResultadoAnalise = {
	veredito: { classificacao: Classificacao; pontuacao: number; resumo: string };
	sinais: Sinal[];
	assunto: string | null;
	remetente: string | null;
	remetente_nome: string | null;
	responder_para: string | null;
	caminho_retorno: string | null;
	destinatarios: string[];
	data: string | null;
	message_id: string | null;
	autenticacao: {
		spf: string | null;
		dkim: string | null;
		dmarc: string | null;
		servidor: string | null;
	};
	caminho: { de: string | null; por: string | null; ip: string | null; data: string | null }[];
	links: { url_desarmada: string; dominio: string | null; texto: string | null }[];
	anexos: { nome: string | null; tipo: string; tamanho: number; sha256: string }[];
	dominios: string[];
	ips: string[];
	limitacoes: string[];
};

export const ROTULO_CLASSIFICACAO: Record<Classificacao, string> = {
	provavelmente_malicioso: 'Provavelmente malicioso',
	suspeito: 'Suspeito',
	sem_sinais_fortes: 'Sem sinais fortes'
};

export const ROTULO_SEVERIDADE: Record<Severidade, string> = {
	alta: 'Alta',
	media: 'Média',
	baixa: 'Baixa',
	info: 'Informativo'
};

/** Devolve a mensagem de erro para o usuário, ou null se o arquivo pode ser enviado. */
export function validarArquivo(nome: string, tamanho: number): string | null {
	const extensao = nome.toLowerCase().split('.').pop();
	if (extensao === 'msg') {
		return 'Arquivos .msg do Outlook não são aceitos. Salve ou baixe a mensagem original no formato .eml.';
	}
	if (extensao !== 'eml') {
		return 'Envie a mensagem original no formato .eml.';
	}
	if (tamanho === 0) return 'O arquivo está vazio.';
	if (tamanho > LIMITE_BYTES) return 'O arquivo passa de 10 MB.';
	return null;
}

/** Situação de um resultado de SPF, DKIM ou DMARC, para colorir a tela. */
export function estadoAutenticacao(valor: string | null): 'ok' | 'falha' | 'neutro' {
	if (valor === 'pass') return 'ok';
	if (valor === 'fail' || valor === 'softfail' || valor === 'permerror') return 'falha';
	return 'neutro';
}

export function formatarTamanho(bytes: number): string {
	if (bytes < 1024) return `${bytes} B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
	return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

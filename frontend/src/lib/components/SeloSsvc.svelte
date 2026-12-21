<script lang="ts">
	// Selo da decisão SSVC. A cor reforça, o texto sempre diz a decisão.
	import { ROTULO_DECISAO, classeDecisao } from '../painel';

	let { decisao, titulo = '' }: { decisao: string; titulo?: string } = $props();
</script>

<span class="selo {classeDecisao(decisao)}" title={titulo || ROTULO_DECISAO[decisao]}>
	{decisao === 'sem_avaliacao' ? '—' : decisao}
</span>

<style>
	.selo {
		display: inline-block;
		font-family: var(--mono);
		font-size: 0.74rem;
		letter-spacing: 0.04em;
		border: 1px solid var(--line);
		color: var(--muted);
		border-radius: 999px;
		padding: 0.1rem 0.55rem;
		white-space: nowrap;
	}
	.act {
		color: #1b0605;
		background: var(--mayday);
		border-color: var(--mayday);
		font-weight: 600;
	}
	.attend {
		color: var(--panpan);
		border-color: var(--panpan);
	}
	.track-mais {
		color: var(--text);
		border-color: var(--muted);
	}
</style>

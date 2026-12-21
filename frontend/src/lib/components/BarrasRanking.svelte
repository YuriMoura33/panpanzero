<script lang="ts">
	// Barras horizontais ordenadas (uma série). Cada linha leva à lista técnica filtrada.
	import { resolve } from '$app/paths';
	import type { FornecedorContagem } from '../painel';

	let { itens, desde }: { itens: FornecedorContagem[]; desde: string } = $props();
	const maximo = $derived(Math.max(1, ...itens.map((i) => i.total)));
</script>

<ul class="ranking">
	{#each itens as item (item.fornecedor)}
		<li>
			<a
				href="{resolve('/tech')}?desde={desde}&fornecedor={encodeURIComponent(item.fornecedor)}"
				title="{item.total} vulnerabilidades{item.ransomware
					? `, ${item.ransomware} com ransomware`
					: ''}"
			>
				<span class="nome">{item.fornecedor}</span>
				<span class="trilho" aria-hidden="true">
					<span class="barra" style:width="{(item.total / maximo) * 100}%"></span>
				</span>
				<span class="valor">{item.total}</span>
			</a>
		</li>
	{/each}
</ul>

<style>
	.ranking {
		list-style: none;
		padding: 0;
		margin: 0;
		display: grid;
		gap: 0.15rem;
	}
	a {
		display: grid;
		grid-template-columns: minmax(7rem, 11rem) 1fr 2.5rem;
		align-items: center;
		gap: 0.75rem;
		padding: 0.3rem 0.35rem;
		border-radius: 6px;
		color: var(--text);
		text-decoration: none;
		font-size: 0.9rem;
	}
	a:hover,
	a:focus-visible {
		background: var(--surface-2);
	}
	a:hover .barra,
	a:focus-visible .barra {
		background: var(--serie-ativa);
	}
	.nome {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.trilho {
		height: 14px;
		display: block;
	}
	.barra {
		display: block;
		height: 100%;
		min-width: 2px;
		background: var(--serie);
		border-radius: 0 4px 4px 0;
	}
	.valor {
		text-align: right;
		font-variant-numeric: tabular-nums;
		color: var(--muted);
	}
</style>

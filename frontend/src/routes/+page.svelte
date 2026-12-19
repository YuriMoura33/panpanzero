<script lang="ts">
	import { resolve } from '$app/paths';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	const niveis = [
		{
			id: 'rotina',
			titulo: 'Rotina',
			texto: 'Ameaças conhecidas e sob controle. Acompanhe, sem desviar o time.'
		},
		{
			id: 'panpan',
			titulo: 'Pan-Pan',
			texto:
				'Urgência: ameaça séria e plausível para você, mas ainda há tempo de agir. É aqui que o projeto mora.'
		},
		{
			id: 'mayday',
			titulo: 'Mayday',
			texto: 'O incidente já aconteceu. Agora é resposta, não prevenção.'
		}
	] as const;
</script>

<svelte:head>
	<title>Pan-Pan Zero · Aja antes do Mayday</title>
</svelte:head>

<section class="hero container">
	<p class="eyebrow">Inteligência de ameaças aberta · Fase 0</p>
	<h1>Aja antes do <span>Mayday</span>.</h1>
	<p class="lead">
		O Pan-Pan Zero reúne fontes abertas de inteligência de ameaças e as transforma em decisões: o
		que mudou, por que importa para você e o que fazer, com fonte, confiança e data de cada número.
	</p>
	<div class="actions">
		<a class="btn primary" href={resolve('/exec')}>Visão executiva</a>
		<a class="btn" href={resolve('/tech')}>Visão técnica</a>
	</div>
	<p class="status {data.api.estado}" role="status">
		<span class="dot" aria-hidden="true"></span>
		{#if data.api.estado === 'ok'}
			API no ar · versão {data.api.versao}
		{:else}
			API indisponível
		{/if}
	</p>
</section>

<section class="container" aria-labelledby="niveis-titulo">
	<h2 id="niveis-titulo" class="eyebrow">Três níveis de sinal</h2>
	<ol class="niveis">
		{#each niveis as nivel (nivel.id)}
			<li class={nivel.id}>
				<span class="dot" aria-hidden="true"></span>
				<h3>{nivel.titulo}</h3>
				<p>{nivel.texto}</p>
			</li>
		{/each}
	</ol>
</section>

<style>
	.hero {
		padding-block: 4.5rem 3rem;
		max-width: 820px;
		margin-inline: max(1.25rem, (100% - 1120px) / 2);
	}
	h1 {
		font-size: clamp(2.2rem, 5vw, 3.6rem);
		line-height: 1.08;
		margin: 0.4rem 0 1rem;
		letter-spacing: -0.02em;
	}
	h1 span {
		color: var(--mayday);
		text-decoration: line-through;
		text-decoration-color: var(--panpan);
		text-decoration-thickness: 0.08em;
	}
	.lead {
		color: var(--muted);
		font-size: 1.1rem;
		max-width: 62ch;
	}
	.actions {
		display: flex;
		gap: 0.75rem;
		margin: 1.75rem 0 1.25rem;
		flex-wrap: wrap;
	}
	.btn {
		padding: 0.7rem 1.15rem;
		border-radius: var(--radius);
		border: 1px solid var(--line);
		color: var(--text);
		text-decoration: none;
		background: var(--surface);
	}
	.btn.primary {
		background: var(--panpan);
		border-color: var(--panpan);
		color: #1a1206;
		font-weight: 600;
	}
	.status {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		font-family: var(--mono);
		font-size: 0.82rem;
		color: var(--muted);
		border: 1px solid var(--line);
		border-radius: 999px;
		padding: 0.3rem 0.8rem;
		margin: 0;
	}
	.status .dot {
		width: 8px;
		height: 8px;
		background: var(--muted);
	}
	.status.ok .dot {
		background: var(--rotina);
	}
	.status.fora .dot {
		background: var(--mayday);
	}
	.niveis {
		list-style: none;
		padding: 0;
		margin: 1rem 0 4rem;
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
		gap: 1rem;
	}
	.niveis li {
		background: var(--surface);
		border: 1px solid var(--line);
		border-top: 3px solid var(--cor);
		border-radius: var(--radius);
		padding: 1.25rem;
	}
	.niveis h3 {
		margin: 0.6rem 0 0.35rem;
		font-family: var(--mono);
		letter-spacing: 0.06em;
	}
	.niveis p {
		margin: 0;
		color: var(--muted);
	}
	.dot {
		display: inline-block;
		width: 10px;
		height: 10px;
		border-radius: 50%;
		background: var(--cor);
	}
	.rotina {
		--cor: var(--rotina);
	}
	.panpan {
		--cor: var(--panpan);
	}
	.mayday {
		--cor: var(--mayday);
	}
</style>

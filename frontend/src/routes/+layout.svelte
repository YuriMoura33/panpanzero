<script lang="ts">
	import '../app.css';
	import favicon from '#lib/assets/favicon.svg';
	import { page } from '$app/state';
	import { resolve } from '$app/paths';
	import type { LayoutProps } from './$types';

	let { children, data }: LayoutProps = $props();

	const links = [
		{ path: '/exec', label: 'Visão executiva' },
		{ path: '/tech', label: 'Visão técnica' },
		{ path: '/analise/email', label: 'Analisar e-mail' },
		{ path: '/analise/indicador', label: 'Analisar indicador' }
	] as const;
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
	<meta
		name="description"
		content="Pan-Pan Zero: inteligência de ameaças aberta para apoio à decisão."
	/>
</svelte:head>

<a class="skip" href="#conteudo">Ir para o conteúdo</a>

<header>
	<div class="container bar">
		<a class="brand" href={resolve('/')} aria-label="Pan-Pan Zero, início">
			<span class="signal" aria-hidden="true"></span>
			<span class="name">PAN-PAN <strong>ZERO</strong></span>
		</a>
		<nav aria-label="Visões">
			{#each links as link (link.path)}
				<a
					href={resolve(link.path)}
					aria-current={page.url.pathname === link.path ? 'page' : undefined}
				>
					{link.label}
				</a>
			{/each}
			{#if data.conta}
				<a
					href={resolve('/conta')}
					class="conta"
					aria-current={page.url.pathname.startsWith('/conta') ? 'page' : undefined}
				>
					{data.conta.nome}
				</a>
			{:else}
				<a
					href={resolve('/entrar')}
					class="conta"
					aria-current={page.url.pathname === '/entrar' ? 'page' : undefined}
				>
					Entrar
				</a>
			{/if}
		</nav>
	</div>
</header>

<main id="conteudo">
	{@render children()}
</main>

<footer>
	<div class="container foot">
		<span>
			Projeto comunitário · código sob <a href="https://www.gnu.org/licenses/agpl-3.0.html">
				AGPL-3.0
			</a>
		</span>
		<span class="eyebrow">Aja antes do Mayday</span>
	</div>
</footer>

<style>
	.skip {
		position: absolute;
		left: -999px;
	}
	.skip:focus {
		left: 1rem;
		top: 1rem;
		background: var(--surface);
		padding: 0.5rem 0.75rem;
		z-index: 10;
	}
	header {
		border-bottom: 1px solid var(--line);
		background: color-mix(in srgb, var(--bg) 88%, transparent);
		position: sticky;
		top: 0;
		backdrop-filter: blur(6px);
		z-index: 5;
	}
	.bar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
		min-height: 64px;
		flex-wrap: wrap;
	}
	.brand {
		display: flex;
		align-items: center;
		gap: 0.65rem;
		color: var(--text);
		text-decoration: none;
		font-family: var(--mono);
		letter-spacing: 0.08em;
	}
	.brand strong {
		color: var(--panpan);
	}
	.signal {
		width: 12px;
		height: 12px;
		border-radius: 50%;
		background: var(--panpan);
		box-shadow: 0 0 0 4px color-mix(in srgb, var(--panpan) 22%, transparent);
	}
	nav {
		display: flex;
		gap: 0.35rem;
	}
	nav a {
		color: var(--muted);
		text-decoration: none;
		padding: 0.4rem 0.8rem;
		border-radius: 999px;
		border: 1px solid transparent;
		font-size: 0.92rem;
	}
	nav a:hover {
		color: var(--text);
	}
	nav a[aria-current='page'] {
		color: var(--text);
		border-color: var(--line);
		background: var(--surface);
	}
	main {
		min-height: calc(100vh - 140px);
	}
	footer {
		border-top: 1px solid var(--line);
		color: var(--muted);
		font-size: 0.85rem;
	}
	.foot {
		display: flex;
		justify-content: space-between;
		gap: 1rem;
		padding-block: 1.25rem;
		flex-wrap: wrap;
	}
</style>

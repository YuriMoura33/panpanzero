<script lang="ts">
	// Perfil SSVC "missão e bem-estar". Formulário GET: funciona sem JavaScript e mantém
	// os outros filtros da página.
	import { MISSOES, type Missao } from '../painel';

	let { missao, manter = {} }: { missao: Missao; manter?: Record<string, string> } = $props();
	const atual = $derived(MISSOES.find((m) => m.valor === missao) ?? MISSOES[1]);
	let formulario: HTMLFormElement | undefined = $state();
</script>

<form method="GET" class="seletor" bind:this={formulario}>
	{#each Object.entries(manter) as [nome, valor] (nome)}
		{#if nome !== 'missao' && nome !== 'pagina'}
			<input type="hidden" name={nome} value={valor} />
		{/if}
	{/each}
	<fieldset>
		<legend>Impacto na sua missão e bem-estar (SSVC)</legend>
		<div class="opcoes">
			{#each MISSOES as opcao (opcao.valor)}
				<label class={{ marcada: opcao.valor === missao }}>
					<input
						type="radio"
						name="missao"
						value={opcao.valor}
						checked={opcao.valor === missao}
						onchange={() => formulario?.requestSubmit()}
					/>
					{opcao.rotulo}
				</label>
			{/each}
		</div>
	</fieldset>
	<noscript><button type="submit">Aplicar</button></noscript>
	<p class="ajuda">{atual.ajuda}</p>
</form>

<style>
	.seletor {
		display: grid;
		gap: 0.35rem;
	}
	fieldset {
		border: 0;
		padding: 0;
		margin: 0;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem 0.9rem;
	}
	legend {
		float: left;
		font-size: 0.85rem;
		color: var(--muted);
	}
	.opcoes {
		display: inline-flex;
		border: 1px solid var(--line);
		border-radius: 999px;
		padding: 2px;
		background: var(--surface);
	}
	label {
		position: relative;
		padding: 0.3rem 0.9rem;
		border-radius: 999px;
		font-size: 0.88rem;
		cursor: pointer;
		color: var(--muted);
	}
	label.marcada {
		background: var(--surface-2);
		color: var(--text);
		font-weight: 600;
	}
	label:focus-within {
		outline: 2px solid var(--panpan);
		outline-offset: 1px;
	}
	input[type='radio'] {
		position: absolute;
		opacity: 0;
		inset: 0;
		margin: 0;
		cursor: pointer;
	}
	.ajuda {
		margin: 0;
		font-size: 0.82rem;
		color: var(--muted);
	}
</style>

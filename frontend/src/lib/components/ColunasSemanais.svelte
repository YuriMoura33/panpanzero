<script lang="ts">
	// Colunas por semana (uma série), com linha de média, dica ao passar o mouse ou focar
	// e tabela equivalente para quem não usa o gráfico.
	import { formatarData, formatarDataCurta, marcasDoEixo, type Semana } from '../painel';

	let { semanas, media }: { semanas: Semana[]; media: number } = $props();

	const largura = 720;
	const altura = 220;
	const margem = { topo: 16, direita: 64, base: 28, esquerda: 32 };
	const areaL = largura - margem.esquerda - margem.direita;
	const areaA = altura - margem.topo - margem.base;

	const marcas = $derived(marcasDoEixo(Math.max(1, media, ...semanas.map((s) => s.total))));
	const topo = $derived(marcas[marcas.length - 1]);
	const faixa = $derived(areaL / Math.max(1, semanas.length));
	const espessura = $derived(Math.min(24, faixa - 2));
	const xColuna = (i: number) => margem.esquerda + i * faixa + (faixa - espessura) / 2;
	const y = (valor: number) => margem.topo + areaA - (valor / topo) * areaA;

	let ativa = $state<number | null>(null);
	const sel = $derived(ativa === null ? null : semanas[ativa]);

	// Coluna com cantos arredondados só no topo (4px), reta na base.
	function coluna(x: number, valor: number): string {
		const alto = (valor / topo) * areaA;
		if (alto <= 0) return '';
		const r = Math.min(4, alto, espessura / 2);
		const base = margem.topo + areaA;
		const cima = base - alto;
		return `M${x},${base}V${cima + r}Q${x},${cima} ${x + r},${cima}H${x + espessura - r}Q${x + espessura},${cima} ${x + espessura},${cima + r}V${base}Z`;
	}
</script>

<figure class="grafico">
	<svg
		viewBox="0 0 {largura} {altura}"
		role="img"
		aria-label="Vulnerabilidades exploradas incluídas por semana, últimas {semanas.length} semanas"
	>
		{#each marcas as marca (marca)}
			<line
				class="grade"
				x1={margem.esquerda}
				x2={largura - margem.direita}
				y1={y(marca)}
				y2={y(marca)}
			/>
			<text class="eixo" x={margem.esquerda - 6} y={y(marca)} dy="0.32em" text-anchor="end">
				{marca}
			</text>
		{/each}

		{#each semanas as semana, i (semana.inicio)}
			<g
				class={['alvo', { ativa: ativa === i }]}
				role="button"
				tabindex="0"
				aria-label="Semana de {formatarData(
					semana.inicio
				)}: {semana.total} vulnerabilidades, {semana.ransomware} com ransomware"
				onpointerenter={() => (ativa = i)}
				onpointerleave={() => (ativa = null)}
				onfocus={() => (ativa = i)}
				onblur={() => (ativa = null)}
			>
				<rect
					x={margem.esquerda + i * faixa}
					y={margem.topo}
					width={faixa}
					height={areaA}
					fill="transparent"
				/>
				<path class="coluna" d={coluna(xColuna(i), semana.total)} />
			</g>
			{#if (semanas.length - 1 - i) % 4 === 0}
				<text class="eixo" x={xColuna(i) + espessura / 2} y={altura - 8} text-anchor="middle">
					{formatarDataCurta(semana.inicio)}
				</text>
			{/if}
		{/each}

		{#if media > 0}
			<line
				class="referencia"
				x1={margem.esquerda}
				x2={largura - margem.direita}
				y1={y(media)}
				y2={y(media)}
			/>
			<text class="eixo rotulo-ref" x={largura - margem.direita + 6} y={y(media)} dy="0.32em">
				média {media.toLocaleString('pt-BR')}
			</text>
		{/if}
	</svg>

	{#if sel && ativa !== null}
		<div
			class="dica"
			style:left="{((margem.esquerda + (ativa + 0.5) * faixa) / largura) * 100}%"
			role="status"
		>
			<strong>{sel.total}</strong> <span>vulnerabilidades</span>
			{#if sel.ransomware}<br /><strong>{sel.ransomware}</strong> <span>com ransomware</span>{/if}
			<br /><span>
				semana de {formatarData(sel.inicio)}{ativa === semanas.length - 1 ? ' (em andamento)' : ''}
			</span>
		</div>
	{/if}

	<details class="tabela">
		<summary>Ver como tabela</summary>
		<table>
			<thead><tr><th>Semana (início)</th><th>Incluídas</th><th>Com ransomware</th></tr></thead>
			<tbody>
				{#each semanas as semana (semana.inicio)}
					<tr>
						<td>{formatarData(semana.inicio)}</td><td>{semana.total}</td><td>
							{semana.ransomware}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</details>
</figure>

<style>
	.grafico {
		position: relative;
		margin: 0;
	}
	svg {
		width: 100%;
		height: auto;
		display: block;
		overflow: visible;
	}
	.grade {
		stroke: var(--line);
		stroke-width: 1;
	}
	.eixo {
		fill: var(--muted);
		font-size: 13px;
		font-variant-numeric: tabular-nums;
	}
	.coluna {
		fill: var(--serie);
		transition: opacity 120ms;
	}
	.alvo {
		cursor: default;
		outline: none;
	}
	.alvo.ativa .coluna {
		fill: var(--serie-ativa);
	}
	.alvo:focus-visible rect {
		stroke: var(--panpan);
		stroke-width: 1.5;
	}
	.referencia {
		stroke: var(--muted);
		stroke-width: 1.5;
		stroke-dasharray: 6 4;
	}
	.dica {
		position: absolute;
		top: 0;
		transform: translateX(-50%);
		background: var(--surface-2);
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 0.45rem 0.65rem;
		font-size: 0.82rem;
		line-height: 1.35;
		pointer-events: none;
		white-space: nowrap;
	}
	.dica span {
		color: var(--muted);
	}
	.tabela {
		margin-top: 0.5rem;
		font-size: 0.85rem;
		color: var(--muted);
	}
	.tabela summary {
		cursor: pointer;
	}
	table {
		border-collapse: collapse;
		margin-top: 0.5rem;
		font-variant-numeric: tabular-nums;
	}
	th,
	td {
		text-align: left;
		padding: 0.2rem 1rem 0.2rem 0;
		border-bottom: 1px solid var(--line);
	}
</style>

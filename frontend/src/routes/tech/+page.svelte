<script lang="ts">
	import { resolve } from '$app/paths';
	import SeletorMissao from '../../lib/components/SeletorMissao.svelte';
	import SeloSsvc from '../../lib/components/SeloSsvc.svelte';
	import {
		DECISOES,
		consultaCom,
		diasAntes,
		formatarData,
		missaoValida,
		type Ssvc
	} from '../../lib/painel';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const lista = $derived(data.lista);
	const f = $derived(data.filtros);
	const totalPaginas = $derived(lista ? Math.max(1, Math.ceil(lista.total / data.porPagina)) : 1);
	const consultaFiltros = $derived(consultaCom(f));
	const missao = $derived(missaoValida(f.missao));

	const ROTULO_EXPLORACAO = { none: 'nenhuma', poc: 'prova de conceito', active: 'ativa' };
	function explicar(s: Ssvc): string {
		const partes = [
			`Exploração ${ROTULO_EXPLORACAO[s.exploracao]}`,
			s.automatizavel ? 'automatizável' : 'não automatizável',
			s.impacto_tecnico === 'total' ? 'impacto técnico total' : 'impacto técnico parcial'
		];
		const nota =
			s.exploracao_cisa !== s.exploracao
				? ` (a CISA registrou "${s.exploracao_cisa}" antes de incluir no KEV)`
				: '';
		return partes.join(', ') + nota + '.';
	}

	const atalhos = [
		{ rotulo: '7 dias', dias: 6 },
		{ rotulo: '30 dias', dias: 29 },
		{ rotulo: '90 dias', dias: 89 }
	];
</script>

<svelte:head>
	<title>Visão técnica · Pan-Pan Zero</title>
</svelte:head>

<section class="container pagina">
	<p class="eyebrow">Visão técnica</p>
	<h1>Vulnerabilidades exploradas ativamente</h1>
	<p class="intro">
		Catálogo CISA KEV: falhas com exploração confirmada, da mais recente para a mais antiga. Filtre
		pelo que você usa e exporte para o seu fluxo de correção.
	</p>

	<div class="perfil">
		<SeletorMissao {missao} manter={f} />
	</div>

	<form method="GET" class="filtros">
		<input type="hidden" name="missao" value={missao} />
		<label class="busca">
			<span>Buscar</span>
			<input name="busca" value={f.busca ?? ''} placeholder="CVE, fabricante, produto ou nome" />
		</label>
		<label>
			<span>Fabricante</span>
			<input name="fornecedor" value={f.fornecedor ?? ''} placeholder="ex.: Microsoft" />
		</label>
		<label>
			<span>Incluídas desde</span>
			<input type="date" name="desde" value={f.desde ?? ''} />
		</label>
		<label>
			<span>Até</span>
			<input type="date" name="ate" value={f.ate ?? ''} />
		</label>
		<label>
			<span>Prioridade SSVC</span>
			<select name="decisao" value={f.decisao ?? ''}>
				<option value="">Todas</option>
				{#each DECISOES as d (d.valor)}
					<option value={d.valor}>{d.valor} · {d.rotulo}</option>
				{/each}
				<option value="sem_avaliacao">Sem análise da CISA</option>
			</select>
		</label>
		<label class="marcar">
			<input type="checkbox" name="ransomware" value="true" checked={f.ransomware === 'true'} />
			<span>Só com uso em ransomware</span>
		</label>
		<div class="acoes">
			<button type="submit">Filtrar</button>
			<a href="{resolve('/tech')}?missao={missao}">Limpar</a>
		</div>
	</form>

	<p class="atalhos">
		Período:
		{#each atalhos as atalho (atalho.dias)}
			<a href="{resolve('/tech')}?desde={diasAntes(atalho.dias)}&missao={missao}">
				{atalho.rotulo}
			</a>
		{/each}
	</p>

	{#if !lista}
		<p class="aviso" role="alert">
			Os dados estão indisponíveis no momento. Tente de novo em alguns minutos.
		</p>
	{:else}
		<div class="resumo">
			<p>
				<strong>{lista.total.toLocaleString('pt-BR')}</strong>
				{lista.total === 1 ? 'vulnerabilidade' : 'vulnerabilidades'}
				{#if lista.total > data.porPagina}· página {data.pagina} de {totalPaginas}{/if}
			</p>
			<a class="exportar" href="{resolve('/tech/exportar.csv')}?{consultaFiltros}" download>
				Exportar CSV
			</a>
		</div>

		{#if lista.itens.length}
			<div class="rolagem">
				<table>
					<thead>
						<tr>
							<th>CVE</th>
							<th>Fabricante e produto</th>
							<th>Falha</th>
							<th>Incluída</th>
							<th>Prazo CISA</th>
							<th>Ransomware</th>
							<th>SSVC</th>
						</tr>
					</thead>
					<tbody>
						{#each lista.itens as v (v.cve_id)}
							<tr>
								<td class="cve">
									<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
									<a
										href="https://nvd.nist.gov/vuln/detail/{v.cve_id}"
										rel="noopener noreferrer"
										target="_blank"
									>
										{v.cve_id}
									</a>
								</td>
								<td><strong>{v.fornecedor}</strong><br /><span class="fraco">{v.produto}</span></td>
								<td>
									<details>
										<summary>{v.nome}</summary>
										<p>{v.descricao}</p>
										<p><strong>Ação:</strong> {v.acao_requerida}</p>
									</details>
								</td>
								<td class="data">{formatarData(v.data_inclusao)}</td>
								<td class="data">{formatarData(v.prazo)}</td>
								<td>
									{#if v.uso_ransomware_conhecido}
										<span class="selo">Confirmado</span>
									{:else}
										<span class="fraco">Não confirmado</span>
									{/if}
								</td>
								<td>
									{#if v.ssvc}
										<SeloSsvc decisao={v.ssvc.decisao} titulo={explicar(v.ssvc)} />
									{:else}
										<SeloSsvc decisao="sem_avaliacao" />
									{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>

			{#if totalPaginas > 1}
				<nav class="paginas" aria-label="Páginas">
					{#if data.pagina > 1}
						<a href="{resolve('/tech')}?{consultaCom(f, data.pagina - 1)}">← Anterior</a>
					{/if}
					{#if data.pagina < totalPaginas}
						<a href="{resolve('/tech')}?{consultaCom(f, data.pagina + 1)}">Próxima →</a>
					{/if}
				</nav>
			{/if}
		{:else}
			<p class="aviso">Nenhuma vulnerabilidade com esses filtros.</p>
		{/if}

		<p class="fonte">
			Fonte: {lista.atribuicao.fonte} ({lista.atribuicao.licenca}). O prazo é o definido pela CISA
			para órgãos federais dos EUA e serve como referência de urgência. Links do CVE levam à NVD;
			este produto usa dados da NVD mas não é endossado nem certificado por ela. A prioridade SSVC
			usa os pontos publicados pela CISA no Vulnrichment (CC0 1.0) e a tabela oficial de decisão;
			passe o mouse sobre o selo para ver os pontos.
		</p>
	{/if}
</section>

<style>
	.pagina {
		padding-block: 3rem;
	}
	h1 {
		font-size: clamp(1.7rem, 4vw, 2.4rem);
		line-height: 1.15;
		margin-block: 0.4rem 0.6rem;
	}
	.intro,
	.fraco,
	.fonte,
	.atalhos {
		color: var(--muted);
	}
	.perfil {
		margin-top: 1.5rem;
	}
	select {
		background: var(--bg);
		color: var(--text);
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 0.5rem 0.65rem;
		font: inherit;
		font-size: 0.92rem;
		color-scheme: dark;
	}
	.filtros {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem 1rem;
		align-items: end;
		margin-top: 1rem;
		padding: 1rem 1.1rem;
		background: var(--surface);
		border: 1px solid var(--line);
		border-radius: var(--radius);
	}
	label {
		display: grid;
		gap: 0.3rem;
		font-size: 0.85rem;
		color: var(--muted);
	}
	.busca {
		flex: 1 1 260px;
	}
	input:not([type='checkbox']) {
		background: var(--bg);
		color: var(--text);
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 0.5rem 0.65rem;
		font: inherit;
		font-size: 0.92rem;
		color-scheme: dark;
	}
	.marcar {
		display: flex;
		align-items: center;
		gap: 0.45rem;
		padding-bottom: 0.55rem;
	}
	.acoes {
		display: flex;
		gap: 0.9rem;
		align-items: center;
	}
	button {
		background: var(--panpan);
		color: #1a1206;
		border: 0;
		border-radius: 8px;
		padding: 0.55rem 1.2rem;
		font-weight: 600;
		cursor: pointer;
	}
	.atalhos {
		display: flex;
		gap: 0.9rem;
		font-size: 0.88rem;
	}
	.aviso {
		border: 1px solid var(--line);
		background: var(--surface);
		padding: 1rem;
		border-radius: var(--radius);
	}
	.resumo {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 1rem;
		margin-top: 1.25rem;
	}
	.exportar {
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 0.4rem 0.8rem;
		text-decoration: none;
		font-size: 0.9rem;
	}
	.rolagem {
		overflow-x: auto;
		border: 1px solid var(--line);
		border-radius: var(--radius);
	}
	table {
		width: 100%;
		border-collapse: collapse;
		font-size: 0.9rem;
	}
	th {
		text-align: left;
		font-weight: 500;
		color: var(--muted);
		font-size: 0.8rem;
		background: var(--surface);
		position: sticky;
		top: 0;
	}
	th,
	td {
		padding: 0.6rem 0.8rem;
		border-bottom: 1px solid var(--line);
		vertical-align: top;
	}
	tbody tr:hover {
		background: color-mix(in srgb, var(--surface) 60%, transparent);
	}
	.cve,
	.data {
		white-space: nowrap;
		font-family: var(--mono);
		font-size: 0.84rem;
		font-variant-numeric: tabular-nums;
	}
	details summary {
		cursor: pointer;
	}
	details p {
		color: var(--muted);
		margin: 0.4rem 0 0;
	}
	.selo {
		font-family: var(--mono);
		font-size: 0.72rem;
		text-transform: uppercase;
		letter-spacing: 0.06em;
		color: var(--mayday);
		border: 1px solid var(--mayday);
		border-radius: 999px;
		padding: 0.1rem 0.5rem;
		white-space: nowrap;
	}
	.paginas {
		display: flex;
		gap: 1.25rem;
		justify-content: center;
		margin-top: 1rem;
	}
	.fonte {
		font-size: 0.85rem;
		margin-top: 1.5rem;
	}
</style>

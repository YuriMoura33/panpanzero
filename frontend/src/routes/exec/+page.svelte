<script lang="ts">
	import { resolve } from '$app/paths';
	import BarrasRanking from '../../lib/components/BarrasRanking.svelte';
	import ColunasSemanais from '../../lib/components/ColunasSemanais.svelte';
	import SeletorMissao from '../../lib/components/SeletorMissao.svelte';
	import SeloSsvc from '../../lib/components/SeloSsvc.svelte';
	import {
		DECISOES,
		ROTULO_DECISAO,
		ROTULO_NIVEL,
		consultaCom,
		diasAntes,
		formatarData,
		formatarDataHora,
		percentual,
		variacao
	} from '../../lib/painel';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const r = $derived(data.resumo);
	const desde30 = $derived(r ? diasAntes(29, r.referencia) : '');
	const recomendacao: Record<string, string> = Object.fromEntries(
		DECISOES.map((d) => [d.valor, d.recomendacao])
	);
	const maiorSsvc = $derived(r ? Math.max(1, ...r.ssvc_30.map((s) => s.total)) : 1);
</script>

<svelte:head>
	<title>Visão executiva · Pan-Pan Zero</title>
</svelte:head>

<section class="container pagina">
	<p class="eyebrow">Visão executiva</p>
	<h1>O que mudou, por que importa e o que fazer.</h1>

	{#if !r}
		<p class="aviso" role="alert">
			Os dados estão indisponíveis no momento. Tente de novo em alguns minutos.
		</p>
	{:else}
		<p class="frescor">
			Vulnerabilidades com exploração ativa confirmada pela CISA (catálogo KEV).
			{#if r.atualizado_em}
				Atualizado em {formatarDataHora(r.atualizado_em)}.
			{:else}
				Ainda não houve coleta.
			{/if}
		</p>

		<SeletorMissao missao={r.missao} />

		<h2 class="secao">Decisões da semana</h2>
		<div class="cartoes">
			{#each r.cartoes as cartao (cartao.titulo)}
				<article class="cartao {cartao.nivel}">
					<p class="nivel">
						<span class="ponto" aria-hidden="true"></span>{ROTULO_NIVEL[cartao.nivel]}
					</p>
					<h3>{cartao.titulo}</h3>
					<dl>
						<dt>O que mudou</dt>
						<dd>{cartao.o_que_mudou}</dd>
						<dt>Por que importa</dt>
						<dd>{cartao.por_que_importa}</dd>
						<dt>O que fazer</dt>
						<dd class="acao">{cartao.o_que_fazer}</dd>
					</dl>
					{#if cartao.evidencias.length}
						<a
							class="evidencias"
							href="{resolve('/tech')}?{consultaCom({ ...cartao.filtro, missao: r.missao })}"
						>
							Ver {cartao.evidencias.length}
							{cartao.evidencias.length === 1 ? 'vulnerabilidade' : 'vulnerabilidades'} na visão técnica
							→
						</a>
					{/if}
				</article>
			{/each}
		</div>

		<h2 class="secao">Números</h2>
		<div class="kpis">
			<div class="kpi">
				<p class="rotulo">Novas nos últimos 7 dias</p>
				<p class="valor">{r.ultimos_7}</p>
				<p class="delta">
					{variacao(r.ultimos_7, r.anteriores_7)} em relação aos 7 dias anteriores
				</p>
			</div>
			<div class="kpi">
				<p class="rotulo">Novas nos últimos 30 dias</p>
				<p class="valor">{r.ultimos_30}</p>
				<p class="delta">média de {r.media_semanal.toLocaleString('pt-BR')} por semana</p>
			</div>
			<div class="kpi">
				<p class="rotulo">Com uso em ransomware (30 dias)</p>
				<p class="valor">{r.ransomware_30}</p>
				<p class="delta">{percentual(r.ransomware_30, r.ultimos_30)}% das novas</p>
			</div>
			<div class="kpi">
				<p class="rotulo">Total no catálogo</p>
				<p class="valor">{r.total_catalogo.toLocaleString('pt-BR')}</p>
				<p class="delta">desde 2021</p>
			</div>
		</div>

		<div class="graficos">
			<section class="painel">
				<h2>Inclusões por semana</h2>
				<p class="sub">Últimas {r.semanas.length} semanas, até {formatarData(r.referencia)}</p>
				<ColunasSemanais semanas={r.semanas} media={r.media_semanal} />
			</section>
			<section class="painel">
				<h2>Fabricantes mais afetados</h2>
				<p class="sub">Inclusões nos últimos 30 dias</p>
				{#if r.fornecedores_30.length}
					<BarrasRanking itens={r.fornecedores_30} desde={desde30} />
				{:else}
					<p class="sub">Nenhuma inclusão no período.</p>
				{/if}
			</section>
		</div>

		<section class="painel ssvc">
			<h2>Prioridade de correção (SSVC)</h2>
			<p class="sub">
				Inclusões dos últimos 30 dias pela árvore de decisão da CISA, com impacto
				{r.missao === 'low' ? 'baixo' : r.missao === 'high' ? 'alto' : 'médio'} na sua missão.
			</p>
			<ul class="lista-ssvc">
				{#each r.ssvc_30 as item (item.decisao)}
					<li>
						<a
							href="{resolve('/tech')}?{consultaCom({
								desde: desde30,
								decisao: item.decisao,
								missao: r.missao
							})}"
						>
							<SeloSsvc decisao={item.decisao} />
							<span class="nome">{ROTULO_DECISAO[item.decisao]}</span>
							<span class="trilho" aria-hidden="true">
								<span class="barra" style:width="{(item.total / maiorSsvc) * 100}%"></span>
							</span>
							<span class="qtd">{item.total}</span>
							<span class="rec">
								{recomendacao[item.decisao] ?? 'A CISA ainda não publicou a análise.'}
							</span>
						</a>
					</li>
				{/each}
			</ul>
		</section>

		<p class="fonte">
			Fontes: CISA Known Exploited Vulnerabilities e CISA Vulnrichment (CC0 1.0). A decisão SSVC
			segue a tabela oficial do guia da CISA (nov/2022); como toda falha do KEV tem exploração
			confirmada, ela entra como "ativa". As regras dos cartões estão no código do projeto e podem
			ser discutidas por qualquer pessoa.
		</p>
	{/if}
</section>

<style>
	.pagina {
		padding-block: 3rem;
	}
	h1 {
		font-size: clamp(1.8rem, 4vw, 2.6rem);
		line-height: 1.15;
		margin-block: 0.4rem 0.6rem;
	}
	.frescor,
	.sub,
	.fonte,
	.delta {
		color: var(--muted);
	}
	.frescor {
		margin-top: 0;
	}
	.aviso {
		border: 1px solid var(--line);
		background: var(--surface);
		padding: 1rem;
		border-radius: var(--radius);
	}
	.secao {
		font-size: 0.8rem;
		font-family: var(--mono);
		text-transform: uppercase;
		letter-spacing: 0.12em;
		color: var(--muted);
		font-weight: 500;
		margin: 2.25rem 0 0.9rem;
	}
	.cartoes {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
		gap: 1rem;
	}
	.cartao {
		background: var(--surface);
		border: 1px solid var(--line);
		border-top: 4px solid var(--rotina);
		border-radius: var(--radius);
		padding: 1.1rem 1.2rem 1.2rem;
		display: flex;
		flex-direction: column;
	}
	.cartao.panpan {
		border-top-color: var(--panpan);
	}
	.cartao.mayday {
		border-top-color: var(--mayday);
	}
	.nivel {
		display: flex;
		align-items: center;
		gap: 0.45rem;
		margin: 0;
		font-family: var(--mono);
		font-size: 0.74rem;
		text-transform: uppercase;
		letter-spacing: 0.12em;
		color: var(--muted);
	}
	.ponto {
		width: 8px;
		height: 8px;
		border-radius: 50%;
		background: var(--rotina);
	}
	.panpan .ponto {
		background: var(--panpan);
	}
	.mayday .ponto {
		background: var(--mayday);
	}
	.cartao h3 {
		margin: 0.45rem 0 0.8rem;
		font-size: 1.12rem;
		line-height: 1.3;
	}
	dl {
		margin: 0;
		display: grid;
		gap: 0.15rem;
		font-size: 0.92rem;
	}
	dt {
		color: var(--muted);
		font-size: 0.78rem;
		text-transform: uppercase;
		letter-spacing: 0.06em;
		margin-top: 0.5rem;
	}
	dd {
		margin: 0;
	}
	.acao {
		font-weight: 600;
	}
	.evidencias {
		margin-top: auto;
		padding-top: 1rem;
		font-size: 0.88rem;
	}
	.kpis {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
		gap: 1rem;
	}
	.kpi {
		background: var(--surface);
		border: 1px solid var(--line);
		border-radius: var(--radius);
		padding: 1rem 1.1rem;
	}
	.kpi p {
		margin: 0;
	}
	.rotulo {
		color: var(--muted);
		font-size: 0.86rem;
	}
	.valor {
		font-size: 2.2rem;
		font-weight: 600;
		line-height: 1.2;
		margin-block: 0.25rem !important;
	}
	.delta {
		font-size: 0.82rem;
	}
	.graficos {
		display: grid;
		grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
		gap: 1rem;
		margin-top: 1rem;
	}
	.painel {
		background: var(--surface);
		border: 1px solid var(--line);
		border-radius: var(--radius);
		padding: 1rem 1.2rem 1.2rem;
		min-width: 0;
	}
	.painel h2 {
		margin: 0;
		font-size: 1.02rem;
	}
	.painel .sub {
		margin: 0.15rem 0 1rem;
		font-size: 0.85rem;
	}
	.ssvc {
		margin-top: 1rem;
	}
	.lista-ssvc {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 0.15rem;
	}
	.lista-ssvc a {
		display: grid;
		grid-template-columns: 4.5rem minmax(9rem, 12rem) minmax(4rem, 1fr) 2.5rem minmax(0, 2fr);
		align-items: center;
		gap: 0.75rem;
		padding: 0.35rem 0.4rem;
		border-radius: 6px;
		color: var(--text);
		text-decoration: none;
		font-size: 0.9rem;
	}
	.lista-ssvc a:hover,
	.lista-ssvc a:focus-visible {
		background: var(--surface-2);
	}
	.lista-ssvc .trilho {
		height: 12px;
	}
	.lista-ssvc .barra {
		display: block;
		height: 100%;
		min-width: 2px;
		background: var(--serie);
		border-radius: 0 4px 4px 0;
	}
	.lista-ssvc .qtd {
		text-align: right;
		font-variant-numeric: tabular-nums;
	}
	.lista-ssvc .rec {
		color: var(--muted);
		font-size: 0.84rem;
	}
	@media (max-width: 860px) {
		.lista-ssvc a {
			grid-template-columns: 4.5rem 1fr 2.5rem;
		}
		.lista-ssvc .trilho,
		.lista-ssvc .rec {
			display: none;
		}
	}
	.fonte {
		margin-top: 2rem;
		font-size: 0.85rem;
	}
	@media (max-width: 860px) {
		.graficos {
			grid-template-columns: 1fr;
		}
	}
</style>

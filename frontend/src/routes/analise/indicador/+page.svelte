<script lang="ts">
	import {
		LIMITE_HASH_BYTES,
		ROTULO_AVALIACAO,
		ROTULO_CLASSIFICACAO_INDICADOR,
		ROTULO_TIPO,
		listaDe,
		sha256DoArquivo
	} from '../../../lib/analise-indicador';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let calculando = $state(false);
	let erroArquivo = $state<string | null>(null);

	let formulario = $state<HTMLFormElement>();
	let campo = $state<HTMLInputElement>();

	const resultado = $derived(data.resultado);
	const fontes = $derived(
		(resultado?.resultados ?? []).map((fonte) => ({
			...fonte,
			portas: listaDe(fonte.dados, 'portas'),
			vulns: listaDe(fonte.dados, 'vulns'),
			tags: listaDe(fonte.dados, 'tags'),
			hostnames: listaDe(fonte.dados, 'hostnames')
		}))
	);

	async function consultarArquivo(evento: Event) {
		const entrada = evento.currentTarget as HTMLInputElement;
		const arquivo = entrada.files?.[0];
		erroArquivo = null;
		if (!arquivo) return;
		if (arquivo.size > LIMITE_HASH_BYTES) {
			erroArquivo = 'O arquivo passa de 200 MB. Calcule o SHA-256 no seu computador e cole aqui.';
			return;
		}
		calculando = true;
		try {
			const hash = await sha256DoArquivo(arquivo);
			// Consulta pelo mesmo formulário: só o hash vai para o servidor.
			if (campo && formulario) {
				campo.value = hash;
				formulario.requestSubmit();
			}
		} catch {
			erroArquivo = 'Não foi possível calcular o hash deste arquivo.';
		} finally {
			calculando = false;
			entrada.value = '';
		}
	}
</script>

<svelte:head>
	<title>Analisar indicador · Pan-Pan Zero</title>
</svelte:head>

<section class="container pagina">
	<p class="eyebrow">Análise de indicador</p>
	<h1>Esse IP, site ou arquivo é perigoso?</h1>
	<p class="intro">
		Cole um endereço IP, domínio, URL ou hash (MD5, SHA-1 ou SHA-256). Consultamos as fontes de
		reputação abertas e mostramos o que cada uma diz.
	</p>
	{#if data.pessoal}
		<p class="pessoal">
			<strong>Modo pessoal.</strong> Como dono desta instalação, você também consulta o VirusTotal e o
			AbuseIPDB, com as suas chaves. Só você vê esses resultados: quem abrir este link verá apenas as
			fontes públicas.
		</p>
	{/if}

	<form method="GET" class="consulta" bind:this={formulario}>
		<label>
			<span>Indicador</span>
			<input
				name="valor"
				bind:this={campo}
				value={data.valor}
				placeholder="8.8.8.8, exemplo.com, https://… ou um hash"
				autocomplete="off"
				spellcheck="false"
				required
			/>
		</label>
		<button type="submit">Consultar</button>
	</form>

	<div class="arquivo">
		<label>
			<span>Ou escolha um arquivo para consultar pelo hash</span>
			<input type="file" onchange={consultarArquivo} disabled={calculando} />
		</label>
		<p class="nota">
			{calculando
				? 'Calculando o SHA-256…'
				: '🔒 O arquivo não sai do seu computador: o navegador calcula o SHA-256 e só ele é consultado.'}
		</p>
		{#if erroArquivo}<p class="erro" role="alert">{erroArquivo}</p>{/if}
	</div>

	{#if data.erro}
		<p class="erro" role="alert">{data.erro}</p>
	{/if}

	{#if resultado}
		<article class="resultado" aria-live="polite">
			<header class="veredito {resultado.veredito.classificacao}">
				<p class="eyebrow">
					{ROTULO_TIPO[resultado.indicador.tipo]} · <code>{resultado.indicador.valor}</code>
				</p>
				<h2>{ROTULO_CLASSIFICACAO_INDICADOR[resultado.veredito.classificacao]}</h2>
				<p>{resultado.veredito.resumo}</p>
			</header>

			{#if resultado.cves_exploradas.length}
				<h3>Vulnerabilidades exploradas ativamente</h3>
				<p class="nota">CVEs deste endereço que estão no catálogo CISA KEV.</p>
				<ul class="lista">
					{#each resultado.cves_exploradas as cve (cve.cve_id)}
						<li>
							<code>{cve.cve_id}</code>
							<span>{cve.nome}</span>
							{#if cve.uso_ransomware_conhecido}<span class="selo alta">ransomware</span>{/if}
						</li>
					{/each}
				</ul>
			{/if}

			{#each fontes as fonte (fonte.fonte_id)}
				<section class="fonte">
					<div class="cabeca">
						<h3>{fonte.fonte_nome}</h3>
						<span class="selo {fonte.avaliacao}">{ROTULO_AVALIACAO[fonte.avaliacao]}</span>
					</div>
					<p>{fonte.resumo}</p>
					{#if fonte.sinais.length}
						<ul class="sinais">
							{#each fonte.sinais as sinal (sinal)}<li>{sinal}</li>{/each}
						</ul>
					{/if}
					<dl>
						{#each fonte.detalhes ?? [] as detalhe (detalhe.rotulo)}
							<dt>{detalhe.rotulo}</dt>
							<dd>{detalhe.valor}</dd>
						{/each}
						{#if fonte.portas.length}<dt>Portas</dt>
							<dd><code>{fonte.portas.join(', ')}</code></dd>{/if}
						{#if fonte.vulns.length}<dt>CVEs ({fonte.vulns.length})</dt>
							<dd>
								<code>
									{fonte.vulns.slice(0, 30).join(', ')}{fonte.vulns.length > 30 ? '…' : ''}
								</code>
							</dd>{/if}
						{#if fonte.tags.length}<dt>Tags</dt>
							<dd><code>{fonte.tags.join(', ')}</code></dd>{/if}
						{#if fonte.hostnames.length}<dt>Nomes</dt>
							<dd><code>{fonte.hostnames.join(', ')}</code></dd>{/if}
					</dl>
					{#if fonte.link}
						<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
						<a href={fonte.link} rel="noopener noreferrer" target="_blank">Ver na fonte ↗</a>
					{/if}
				</section>
			{/each}

			{#if resultado.limitacoes.length || resultado.fontes_nao_consultadas.length}
				<h3>O que não foi verificado</h3>
				<ul class="limitacoes">
					{#each resultado.limitacoes as limitacao (limitacao)}<li>{limitacao}</li>{/each}
					{#each resultado.fontes_nao_consultadas as fonte (fonte.nome)}
						<li><strong>{fonte.nome}:</strong> {fonte.motivo}</li>
					{/each}
				</ul>
			{/if}
		</article>
	{/if}
</section>

<style>
	.pagina {
		padding-block: 3rem;
		max-width: 860px;
	}
	h1 {
		font-size: clamp(1.7rem, 4vw, 2.4rem);
		line-height: 1.15;
		margin-block: 0.4rem 0.8rem;
	}
	.intro,
	.nota {
		color: var(--muted);
	}
	.nota {
		font-size: 0.9rem;
	}
	.consulta {
		display: flex;
		gap: 0.75rem;
		align-items: end;
		flex-wrap: wrap;
		margin-top: 1.5rem;
		padding: 1.25rem;
		background: var(--surface);
		border: 1px solid var(--line);
		border-radius: var(--radius);
	}
	label {
		display: grid;
		gap: 0.4rem;
		flex: 1 1 360px;
		font-size: 0.9rem;
		color: var(--muted);
	}
	input[name='valor'] {
		background: var(--bg);
		color: var(--text);
		border: 1px solid var(--line);
		border-radius: 8px;
		padding: 0.6rem 0.75rem;
		font-family: var(--mono);
		font-size: 0.95rem;
	}
	input[type='file'] {
		color: var(--text);
	}
	.arquivo {
		margin-top: 1rem;
	}
	button {
		background: var(--panpan);
		color: #1a1206;
		border: 0;
		border-radius: 8px;
		padding: 0.65rem 1.3rem;
		font-weight: 600;
		cursor: pointer;
	}
	.erro {
		border: 1px solid var(--mayday);
		background: color-mix(in srgb, var(--mayday) 12%, transparent);
		padding: 0.8rem 1rem;
		border-radius: var(--radius);
	}
	.resultado {
		margin-top: 2rem;
	}
	.veredito {
		padding: 1.4rem;
		border-radius: var(--radius);
		border: 1px solid var(--line);
		border-left: 6px solid var(--muted);
		background: var(--surface);
	}
	.veredito h2 {
		margin: 0.2rem 0 0.4rem;
	}
	.veredito p {
		margin: 0;
	}
	.veredito.sem_registros {
		border-left-color: var(--rotina);
	}
	.veredito.suspeito,
	.veredito.exposto {
		border-left-color: var(--panpan);
	}
	.veredito.malicioso {
		border-left-color: var(--mayday);
	}
	h3 {
		margin: 2rem 0 0.5rem;
	}
	.pessoal {
		margin: 0 0 1.25rem;
		padding: 0.75rem 1rem;
		border-left: 3px solid var(--serie);
		background: var(--surface-2);
		border-radius: 4px;
		max-width: 70ch;
	}

	.fonte {
		margin-top: 1.25rem;
		padding: 0 1.1rem 1rem;
		background: var(--surface);
		border: 1px solid var(--line);
		border-radius: var(--radius);
	}
	.cabeca {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 1rem;
	}
	.cabeca h3 {
		margin: 1rem 0 0.3rem;
	}
	.selo {
		font-family: var(--mono);
		font-size: 0.72rem;
		text-transform: uppercase;
		letter-spacing: 0.08em;
		padding: 0.15rem 0.55rem;
		border-radius: 999px;
		border: 1px solid var(--line);
		color: var(--muted);
		white-space: nowrap;
	}
	.selo.malicioso,
	.selo.alta {
		color: var(--mayday);
		border-color: var(--mayday);
	}
	.selo.suspeito,
	.selo.exposicao {
		color: var(--panpan);
		border-color: var(--panpan);
	}
	.selo.sem_sinais,
	.selo.sem_registro {
		color: var(--rotina);
		border-color: var(--rotina);
	}
	.sinais {
		color: var(--panpan);
	}
	dl {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: 0.35rem 0.9rem;
		font-size: 0.92rem;
	}
	dt {
		color: var(--muted);
	}
	dd {
		margin: 0;
	}
	.eyebrow code {
		text-transform: none;
		letter-spacing: normal;
	}
	code {
		font-family: var(--mono);
		font-size: 0.86rem;
		overflow-wrap: anywhere;
	}
	ul {
		padding: 0;
		list-style: none;
	}
	.lista li {
		display: flex;
		flex-wrap: wrap;
		gap: 0.3rem 0.7rem;
		align-items: center;
		padding: 0.45rem 0;
		border-bottom: 1px solid var(--line);
	}
	.limitacoes li {
		color: var(--muted);
		padding: 0.3rem 0 0.3rem 1rem;
		border-left: 2px solid var(--line);
		margin-bottom: 0.4rem;
	}
</style>

<script lang="ts">
	import { enhance, type SubmitFunction } from '$app/forms';
	import {
		ROTULO_CLASSIFICACAO,
		ROTULO_SEVERIDADE,
		estadoAutenticacao,
		formatarTamanho
	} from '../../../lib/analise-email';
	import { resolve } from '$app/paths';
	import type { PageProps } from './$types';

	let { form }: PageProps = $props();
	let enviando = $state(false);

	const resultado = $derived(form && 'resultado' in form ? form.resultado : null);
	const erro = $derived(form && 'erro' in form ? form.erro : null);
	const v = $derived(resultado?.veredito);

	const aoEnviar: SubmitFunction = () => {
		enviando = true;
		return async ({ update }) => {
			await update({ reset: false });
			enviando = false;
		};
	};

	// Envio sem recarregar a página; sem JavaScript, o formulário funciona do jeito normal.
	const melhorarFormulario = (formulario: HTMLFormElement) => {
		const melhorado = enhance(formulario, aoEnviar);
		return () => melhorado.destroy();
	};
</script>

<svelte:head>
	<title>Análise de e-mail · Pan-Pan Zero</title>
</svelte:head>

<section class="container pagina">
	<p class="eyebrow">Análise de e-mail</p>
	<h1>Recebeu um e-mail estranho? Descubra se é golpe.</h1>
	<p class="intro">
		Envie a mensagem original no formato <strong>.eml</strong>. Verificamos a autenticação do
		remetente, os links e os anexos, e explicamos cada sinal de risco.
	</p>

	<form method="POST" enctype="multipart/form-data" {@attach melhorarFormulario}>
		<label class="arquivo">
			<span>Arquivo .eml (até 10 MB)</span>
			<input type="file" name="arquivo" accept=".eml,message/rfc822" required />
		</label>
		<button type="submit" disabled={enviando}>{enviando ? 'Analisando…' : 'Analisar'}</button>
	</form>

	<details class="ajuda">
		<summary>Como salvar o e-mail como .eml</summary>
		<ul>
			<li><strong>Gmail:</strong> abra a mensagem, menu ⋮ → "Fazer o download da mensagem".</li>
			<li>
				<strong>Outlook na web:</strong> abra a mensagem, menu ⋯ → "Salvar como" (gera .eml).
			</li>
			<li>
				<strong>Thunderbird e Apple Mail:</strong> arraste a mensagem para a área de trabalho ou use "Salvar
				como".
			</li>
		</ul>
	</details>

	<p class="privacidade">
		🔒 O e-mail é analisado em memória e descartado em seguida: nada é guardado. Os links nunca são
		abertos e os anexos nunca são executados.
	</p>

	{#if erro}
		<p class="erro" role="alert">{erro}</p>
	{/if}

	{#if resultado && v}
		<article class="resultado" aria-live="polite">
			<header class="veredito {v.classificacao}">
				<div>
					<p class="eyebrow">Veredito</p>
					<h2>{ROTULO_CLASSIFICACAO[v.classificacao]}</h2>
					<p>{v.resumo}</p>
				</div>
				<div class="pontuacao" aria-label="Pontuação de risco {v.pontuacao} de 100">
					<strong>{v.pontuacao}</strong><span>/100</span>
				</div>
			</header>

			{#if resultado.sinais.length}
				<h3>Sinais encontrados</h3>
				<ul class="sinais">
					{#each resultado.sinais as sinal (sinal.codigo + sinal.detalhe)}
						<li class="sinal {sinal.severidade}">
							<span class="selo">{ROTULO_SEVERIDADE[sinal.severidade]}</span>
							<div>
								<strong>{sinal.titulo}</strong>
								<p>{sinal.detalhe}</p>
							</div>
						</li>
					{/each}
				</ul>
			{/if}

			{#if resultado.limitacoes.length}
				<h3>O que não foi possível verificar</h3>
				<ul class="limitacoes">
					{#each resultado.limitacoes as limitacao (limitacao)}
						<li>{limitacao}</li>
					{/each}
				</ul>
			{/if}

			<h3>Detalhes técnicos</h3>
			<div class="grade">
				<section>
					<h4>Mensagem</h4>
					<dl>
						<dt>Assunto</dt>
						<dd>{resultado.assunto ?? '—'}</dd>
						<dt>De</dt>
						<dd>
							{#if resultado.remetente_nome}{resultado.remetente_nome} ·{/if}
							<code>{resultado.remetente ?? '—'}</code>
						</dd>
						<dt>Responder para</dt>
						<dd><code>{resultado.responder_para ?? '—'}</code></dd>
						<dt>Return-Path</dt>
						<dd><code>{resultado.caminho_retorno ?? '—'}</code></dd>
						<dt>Data</dt>
						<dd>{resultado.data ?? '—'}</dd>
					</dl>
				</section>
				<section>
					<h4>Autenticação</h4>
					<ul class="auth">
						{#each [['SPF', resultado.autenticacao.spf], ['DKIM', resultado.autenticacao.dkim], ['DMARC', resultado.autenticacao.dmarc]] as [nome, valor] (nome)}
							<li class={estadoAutenticacao(valor)}>
								<span>{nome}</span><code>{valor ?? 'sem dado'}</code>
							</li>
						{/each}
					</ul>
					{#if resultado.autenticacao.servidor}
						<p class="nota">Registrado por <code>{resultado.autenticacao.servidor}</code></p>
					{/if}
				</section>
			</div>

			{#if resultado.caminho.length}
				<h4>Caminho da mensagem (do primeiro ao último servidor)</h4>
				<ol class="caminho">
					{#each resultado.caminho as salto, i (i)}
						<li>
							<code>{salto.de ?? '?'}</code>
							{#if salto.ip}<code class="ip">{salto.ip}</code>{/if}
							→ <code>{salto.por ?? '?'}</code>
						</li>
					{/each}
				</ol>
			{/if}

			{#if resultado.links.length}
				<h4>Links ({resultado.links.length})</h4>
				<p class="nota">Desarmados para não serem clicados por engano.</p>
				<ul class="lista-mono">
					{#each resultado.links as link, i (i)}
						<li>
							<code>{link.url_desarmada}</code>
							{#if link.texto}<span class="texto-link">texto: "{link.texto}"</span>{/if}
						</li>
					{/each}
				</ul>
			{/if}

			{#if resultado.anexos.length}
				<h4>Anexos ({resultado.anexos.length})</h4>
				<ul class="lista-mono">
					{#each resultado.anexos as anexo (anexo.sha256 + anexo.nome)}
						<li>
							<strong>{anexo.nome ?? 'sem nome'}</strong>
							<span>{anexo.tipo} · {formatarTamanho(anexo.tamanho)}</span>
							<code>SHA-256 {anexo.sha256}</code>
							<a
								class="consultar"
								href="{resolve('/analise/indicador')}?valor={encodeURIComponent(anexo.sha256)}"
							>
								Consultar
							</a>
						</li>
					{/each}
				</ul>
			{/if}

			{#if resultado.dominios.length || resultado.ips.length}
				<h4>Indicadores (IOCs)</h4>
				<ul class="lista-mono">
					{#each resultado.dominios as dominio (dominio)}
						<li>
							<span class="tipo">domínio</span><code>{dominio}</code>
							<a
								class="consultar"
								href="{resolve('/analise/indicador')}?valor={encodeURIComponent(dominio)}"
							>
								Consultar
							</a>
						</li>
					{/each}
					{#each resultado.ips as ip (ip)}
						<li>
							<span class="tipo">IP</span><code>{ip}</code>
							<a
								class="consultar"
								href="{resolve('/analise/indicador')}?valor={encodeURIComponent(ip)}"
							>
								Consultar
							</a>
						</li>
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
	.privacidade,
	.nota,
	.ajuda {
		color: var(--muted);
	}
	form {
		display: flex;
		gap: 0.75rem;
		align-items: end;
		flex-wrap: wrap;
		margin-block: 1.5rem 0.75rem;
		padding: 1.25rem;
		background: var(--surface);
		border: 1px solid var(--line);
		border-radius: var(--radius);
	}
	.arquivo {
		display: grid;
		gap: 0.4rem;
		flex: 1 1 320px;
		font-size: 0.9rem;
		color: var(--muted);
	}
	input[type='file'] {
		color: var(--text);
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
	button:disabled {
		opacity: 0.6;
		cursor: wait;
	}
	.ajuda summary {
		cursor: pointer;
	}
	.privacidade {
		font-size: 0.9rem;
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
		display: flex;
		justify-content: space-between;
		gap: 1.5rem;
		padding: 1.4rem;
		border-radius: var(--radius);
		border: 1px solid var(--line);
		border-left: 6px solid var(--rotina);
		background: var(--surface);
	}
	.veredito h2 {
		margin: 0.2rem 0 0.4rem;
	}
	.veredito p {
		margin: 0;
	}
	.veredito.suspeito {
		border-left-color: var(--panpan);
	}
	.veredito.provavelmente_malicioso {
		border-left-color: var(--mayday);
	}
	.pontuacao {
		font-family: var(--mono);
		text-align: right;
		white-space: nowrap;
	}
	.pontuacao strong {
		font-size: 2.4rem;
	}
	.pontuacao span {
		color: var(--muted);
	}
	h3 {
		margin-top: 2rem;
	}
	h4 {
		margin: 1.5rem 0 0.5rem;
		color: var(--muted);
		font-weight: 600;
	}
	ul,
	ol {
		padding: 0;
		list-style: none;
	}
	.sinal {
		display: flex;
		gap: 0.9rem;
		align-items: start;
		padding: 0.8rem 0;
		border-bottom: 1px solid var(--line);
	}
	.sinal p {
		margin: 0.2rem 0 0;
		color: var(--muted);
	}
	.selo {
		font-family: var(--mono);
		font-size: 0.72rem;
		text-transform: uppercase;
		letter-spacing: 0.08em;
		padding: 0.15rem 0.5rem;
		border-radius: 999px;
		border: 1px solid var(--line);
		min-width: 6.5rem;
		text-align: center;
	}
	.sinal.alta .selo {
		color: var(--mayday);
		border-color: var(--mayday);
	}
	.sinal.media .selo {
		color: var(--panpan);
		border-color: var(--panpan);
	}
	.sinal.baixa .selo {
		color: var(--rotina);
		border-color: var(--rotina);
	}
	.limitacoes li {
		color: var(--muted);
		padding: 0.3rem 0 0.3rem 1rem;
		border-left: 2px solid var(--line);
		margin-bottom: 0.4rem;
	}
	.grade {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
		gap: 1rem;
	}
	.grade section {
		background: var(--surface);
		border: 1px solid var(--line);
		border-radius: var(--radius);
		padding: 0 1rem 1rem;
	}
	dl {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: 0.35rem 0.9rem;
		margin: 0;
		font-size: 0.92rem;
	}
	dt {
		color: var(--muted);
	}
	dd {
		margin: 0;
		overflow-wrap: anywhere;
	}
	code {
		font-family: var(--mono);
		font-size: 0.86rem;
		overflow-wrap: anywhere;
	}
	.auth li {
		display: flex;
		justify-content: space-between;
		padding: 0.4rem 0;
		border-bottom: 1px solid var(--line);
	}
	.auth li.ok code {
		color: var(--rotina);
	}
	.auth li.falha code {
		color: var(--mayday);
	}
	.auth li.neutro code {
		color: var(--muted);
	}
	.caminho li,
	.lista-mono li {
		display: flex;
		flex-wrap: wrap;
		gap: 0.3rem 0.7rem;
		padding: 0.45rem 0;
		border-bottom: 1px solid var(--line);
	}
	.ip {
		color: var(--panpan);
	}
	.texto-link,
	.lista-mono span {
		color: var(--muted);
		font-size: 0.88rem;
	}
	.consultar {
		margin-left: auto;
		font-size: 0.85rem;
	}
	.tipo {
		font-family: var(--mono);
		text-transform: uppercase;
		font-size: 0.72rem;
		min-width: 4.5rem;
	}
	@media (max-width: 560px) {
		.veredito {
			flex-direction: column;
		}
		.pontuacao {
			text-align: left;
		}
	}
</style>

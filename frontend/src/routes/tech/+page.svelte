<svelte:head>
	<title>Visão técnica · Pan-Pan Zero</title>
</svelte:head>

<section class="container placeholder">
	<p class="eyebrow">Visão técnica · em construção</p>
	<h1>Fila de ação com evidência e fonte.</h1>
	<p>Planejado para o MVP:</p>
	<ul>
		<li>Fila de vulnerabilidades priorizada por SSVC (KEV, EPSS, CVSS e exploração pública)</li>
		<li>IoCs recentes com exportação em STIX 2.1, CSV e JSON</li>
		<li>Ransomware por setor e país, com técnicas MITRE ATT&amp;CK</li>
		<li>Alertas do CERT.br e do CTIR Gov</li>
		<li>Painel de proveniência: status, licença e confiabilidade de cada fonte</li>
	</ul>
</section>

<style>
	.placeholder {
		padding-block: 3.5rem;
		max-width: 760px;
	}
	h1 {
		font-size: clamp(1.8rem, 4vw, 2.6rem);
		line-height: 1.15;
	}
	p,
	li {
		color: var(--muted);
	}
</style>

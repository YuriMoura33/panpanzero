<script lang="ts">
	import type { PageProps } from './$types';

	let { form }: PageProps = $props();
</script>

<svelte:head>
	<title>Sair dos alertas · Pan-Pan Zero</title>
	<meta name="robots" content="noindex" />
</svelte:head>

<section class="container estreita conta-ui">
	<p class="eyebrow">Alertas por e-mail</p>
	<h1>Sair dos alertas</h1>
	{#if form?.feito}
		<p class="ok" role="status">
			Pronto: você não vai mais receber os alertas Mayday/Pan-Pan. Para voltar, entre na sua conta e
			escolha em Minha conta.
		</p>
	{:else if form}
		<p class="erro" role="alert">Não foi possível concluir agora. Tente de novo em instantes.</p>
	{:else}
		<p class="ajuda">
			Confirme para parar de receber os alertas Mayday/Pan-Pan por e-mail. Os avisos de segurança da
			sua conta continuam.
		</p>
		<form method="POST">
			<button type="submit">Confirmar e sair dos alertas</button>
		</form>
	{/if}
</section>

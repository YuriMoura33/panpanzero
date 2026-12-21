<script lang="ts">
	import { resolve } from '$app/paths';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
</script>

<svelte:head>
	<title>Entrar · Pan-Pan Zero</title>
</svelte:head>

<section class="container estreita conta-ui">
	<p class="eyebrow">Conta</p>
	<h1>Não foi possível entrar</h1>
	<p class="erro" role="alert">{data.erro}</p>
	<p><a href={resolve('/entrar')}>Voltar para Entrar</a></p>
</section>

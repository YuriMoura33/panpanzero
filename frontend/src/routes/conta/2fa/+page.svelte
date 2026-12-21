<script lang="ts">
	import { resolve } from '$app/paths';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	// A etapa "ler" precisa do QR; se ele se perdeu (erro no código), gera outro.
	const etapa = $derived(
		form?.etapa === 'pronto' ? 'pronto' : form && 'qr' in form && form.qr ? 'ler' : 'inicio'
	);
	const obrigatorio = $derived(data.usuario.papel === 'dono');
</script>

<svelte:head>
	<title>Verificação em duas etapas · Pan-Pan Zero</title>
</svelte:head>

<section class="container estreita conta-ui">
	<p class="eyebrow">Minha conta</p>
	<h1>Verificação em duas etapas</h1>

	{#if data.usuario.totp_ativo && etapa !== 'pronto'}
		<p>Já está ativa nesta conta.</p>
		<a href={resolve('/conta')}>Voltar para Minha conta</a>
	{:else if etapa === 'pronto' && form && 'codigos' in form && form.codigos}
		<p class="ok" role="status">Pronto: a verificação em duas etapas está ativa.</p>
		<div class="bloco">
			<h2>Códigos de recuperação</h2>
			<p>
				Guarde estes 10 códigos num lugar seguro (gerenciador de senhas ou papel). Cada um entra uma
				vez se você perder o celular. <strong>Eles não serão mostrados de novo.</strong>
			</p>
			<ul class="codigos">
				{#each form.codigos as c (c)}<li><code>{c}</code></li>{/each}
			</ul>
		</div>
		<a href={resolve('/conta')}>Continuar para Minha conta</a>
	{:else}
		{#if obrigatorio}
			<p>
				Como dono da instalação, você precisa ativar a verificação em duas etapas antes de
				continuar. Ela protege as chaves de API e a gestão de membros.
			</p>
		{/if}
		<p class="ajuda">
			Use um aplicativo autenticador, como Aegis, 2FAS, Google Authenticator ou o do seu gerenciador
			de senhas.
		</p>
		{#if form?.erro}<p class="erro" role="alert">{form.erro}</p>{/if}

		{#if etapa === 'ler' && form && 'qr' in form}
			<div class="bloco">
				<ol>
					<li>No aplicativo, adicione uma conta lendo o QR code abaixo.</li>
					<li>Digite o código de 6 dígitos que aparecer.</li>
				</ol>
				<img src={form.qr} alt="QR code para o aplicativo autenticador" width="240" height="240" />
				<details>
					<summary>Não consegue ler o QR code?</summary>
					<p>Digite esta chave no aplicativo: <code class="segredo">{form.segredo}</code></p>
				</details>
				<form method="POST" action="?/confirmar" class="linha">
					<input
						name="codigo"
						inputmode="numeric"
						autocomplete="one-time-code"
						maxlength="6"
						placeholder="123456"
						required
					/>
					<button type="submit">Ativar</button>
				</form>
			</div>
		{:else}
			<form method="POST" action="?/iniciar">
				<button type="submit">Começar</button>
			</form>
		{/if}
	{/if}
</section>

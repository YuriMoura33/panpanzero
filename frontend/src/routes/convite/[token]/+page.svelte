<script lang="ts">
	import { resolve } from '$app/paths';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	const convite = $derived(data.convite);
</script>

<svelte:head>
	<title>Convite · Pan-Pan Zero</title>
	<meta name="robots" content="noindex" />
</svelte:head>

<section class="container estreita conta-ui">
	<p class="eyebrow">Conta</p>
	{#if !convite}
		<h1>Link inválido</h1>
		<p>Este link já foi usado ou expirou. Peça um novo ao dono da instalação.</p>
		<p><a href={resolve('/entrar')}>Ir para Entrar</a></p>
	{:else}
		<h1>{convite.tipo === 'cadastro' ? 'Criar sua conta' : 'Criar senha nova'}</h1>
		<p class="ajuda">
			Conta: <strong>{convite.email}</strong>
			{#if convite.papel === 'dono'}· dono da instalação{/if}
		</p>
		{#if convite.tipo === 'redefinicao'}
			<p class="ajuda">
				A senha antiga e a verificação em duas etapas serão desativadas, e todas as sessões abertas
				serão encerradas.
			</p>
		{/if}

		{#if form?.erro}
			<p class="erro" role="alert">{form.erro}</p>
		{/if}

		<form method="POST" class="bloco">
			{#if convite.tipo === 'cadastro'}
				<label>
					<span>Como quer ser chamado</span>
					<input name="nome" maxlength="100" value={form?.nome ?? ''} required />
				</label>
			{/if}
			<input type="hidden" name="email" value={convite.email} autocomplete="username" />
			<label>
				<span>Senha (de 15 a 128 caracteres)</span>
				<input
					name="senha"
					type="password"
					minlength="15"
					maxlength="128"
					autocomplete="new-password"
					required
				/>
			</label>
			<label>
				<span>Repita a senha</span>
				<input
					name="confirmacao"
					type="password"
					minlength="15"
					maxlength="128"
					autocomplete="new-password"
					required
				/>
			</label>
			<p class="ajuda">
				Dica: use uma frase longa, como "café forte antes do mayday". Não há exigência de símbolos
				ou números.
			</p>
			<button type="submit">{convite.tipo === 'cadastro' ? 'Criar conta' : 'Salvar senha'}</button>
		</form>
		{#if convite.papel === 'dono' && convite.tipo === 'cadastro'}
			<p class="ajuda">
				Em seguida você vai ativar a verificação em duas etapas, obrigatória para o dono.
			</p>
		{/if}
	{/if}
</section>

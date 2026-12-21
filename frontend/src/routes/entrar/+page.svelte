<script lang="ts">
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	const etapa = $derived(form?.etapa ?? data.etapa);
</script>

<svelte:head>
	<title>Entrar · Pan-Pan Zero</title>
</svelte:head>

<section class="container estreita conta-ui">
	<p class="eyebrow">Conta</p>
	<h1>Entrar</h1>

	{#if form?.erro}
		<p class="erro" role="alert">{form.erro}</p>
	{/if}

	{#if etapa === 'codigo'}
		<form method="POST" action="?/codigo" class="bloco">
			<label>
				<span>Código do aplicativo autenticador</span>
				<input
					name="codigo"
					inputmode="numeric"
					autocomplete="one-time-code"
					maxlength="32"
					required
				/>
			</label>
			<p class="ajuda">Sem o celular? Use um dos códigos de recuperação (formato abc123-def456).</p>
			<button type="submit">Confirmar</button>
		</form>
		<form method="POST" action="?/recomecar">
			<button type="submit" class="link">Voltar</button>
		</form>
	{:else}
		<form method="POST" action="?/senha" class="bloco">
			<label>
				<span>E-mail</span>
				<input
					name="email"
					type="email"
					autocomplete="username"
					value={form && 'email' in form ? form.email : ''}
					required
				/>
			</label>
			<label>
				<span>Senha</span>
				<input name="senha" type="password" autocomplete="current-password" required />
			</label>
			<button type="submit">Entrar</button>
		</form>
		{#if data.provedores.length}
			<div class="bloco provedores">
				{#each data.provedores as p (p.nome)}
					<form method="POST" action="?/oauth">
						<input type="hidden" name="provedor" value={p.nome} />
						<button type="submit" class="secundario">Entrar com {p.rotulo}</button>
					</form>
				{/each}
				<p class="ajuda">
					Funciona depois que você ligar a conta do {data.provedores
						.map((p) => p.rotulo)
						.join(' ou do ')} em Minha conta.
				</p>
			</div>
		{/if}
		<p class="ajuda">
			As contas são criadas por convite. Esqueceu a senha? Peça ao dono da instalação um link de
			redefinição.
		</p>
	{/if}
</section>

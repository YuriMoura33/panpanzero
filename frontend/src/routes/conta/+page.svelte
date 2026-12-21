<script lang="ts">
	import { resolve } from '$app/paths';
	import { MISSOES, formatarData } from '../../lib/painel';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
	const u = $derived(data.usuario);
	const missao = $derived(u.preferencias.missao ?? 'medium');
	const vinculoDe = (nome: string) => data.vinculos.find((v) => v.provedor === nome);
	const msg = (secao: string) => (form?.secao === secao ? form : null);
</script>

<svelte:head>
	<title>Minha conta · Pan-Pan Zero</title>
</svelte:head>

<section class="container estreita conta-ui">
	<p class="eyebrow">Minha conta</p>
	<h1>Olá, {u.nome}</h1>
	<p class="ajuda">
		{u.email} · {u.papel === 'dono' ? 'dono da instalação' : 'membro'} · conta criada em
		{formatarData(u.criado_em.slice(0, 10))}
	</p>

	<div class="atalhos-conta">
		{#if u.papel === 'dono'}<a href={resolve('/conta/membros')}>Membros e convites</a>{/if}
		<a href={resolve('/conta/exportar')} download>Baixar meus dados</a>
		<form method="POST" action="/sair"><button type="submit" class="link">Sair</button></form>
	</div>

	<section class="bloco">
		<h2>Perfil SSVC padrão</h2>
		<p class="ajuda">Impacto que as visões usam quando você não escolhe outro na página.</p>
		<form method="POST" action="?/preferencias" class="linha">
			<select name="missao" value={missao}>
				{#each MISSOES as m (m.valor)}<option value={m.valor}>{m.rotulo}</option>{/each}
			</select>
			<button type="submit">Salvar</button>
		</form>
		{#if msg('preferencias')?.erro}<p class="erro" role="alert">{msg('preferencias')?.erro}</p>{/if}
		{#if msg('preferencias')?.ok}<p class="ok" role="status">{msg('preferencias')?.ok}</p>{/if}
	</section>

	<section class="bloco">
		<h2>Alertas por e-mail</h2>
		<p class="ajuda">
			Um e-mail logo após cada coleta quando entra no catálogo da CISA uma falha já usada por
			ransomware (Mayday) ou, se escolher, com decisão SSVC Act no seu perfil acima (Pan-Pan). Cada
			falha é avisada uma vez, e todo e-mail tem um link para sair.
		</p>
		{#if !data.alertas.email_configurado}
			<p class="ajuda">
				O envio de e-mail ainda não está configurado nesta instalação: a inscrição fica salva e
				passa a valer quando ele estiver.
			</p>
		{/if}
		<form method="POST" action="?/alertas" class="linha">
			<select name="niveis" value={data.alertas.niveis ?? ''} aria-label="Alertas por e-mail">
				<option value="">Não receber</option>
				<option value="mayday">Só Mayday (ransomware)</option>
				<option value="mayday_panpan">Mayday e Pan-Pan (SSVC Act)</option>
			</select>
			<button type="submit">Salvar</button>
		</form>
		{#if msg('alertas')?.erro}<p class="erro" role="alert">{msg('alertas')?.erro}</p>{/if}
		{#if msg('alertas')?.ok}<p class="ok" role="status">{msg('alertas')?.ok}</p>{/if}
	</section>

	<section class="bloco">
		<h2>Verificação em duas etapas</h2>
		{#if u.totp_ativo}
			<p>Ativa. Para gerar códigos de recuperação novos (os antigos deixam de valer):</p>
			<form method="POST" action="?/codigos" class="linha">
				<input
					name="senha"
					type="password"
					placeholder="Senha"
					autocomplete="current-password"
					required
				/>
				<input
					name="codigo"
					inputmode="numeric"
					placeholder="Código do app"
					autocomplete="one-time-code"
					required
				/>
				<button type="submit">Gerar códigos</button>
			</form>
			{#if msg('codigos')?.erro}<p class="erro" role="alert">{msg('codigos')?.erro}</p>{/if}
			{#if form?.secao === 'codigos' && 'codigos' in form && form.codigos}
				<p class="ok">Guarde estes códigos agora. Eles não serão mostrados de novo:</p>
				<ul class="codigos">
					{#each form.codigos as c (c)}<li><code>{c}</code></li>{/each}
				</ul>
			{/if}
		{:else}
			<p>Desativada. Recomendamos ativar.</p>
			<a href={resolve('/conta/2fa')}>Ativar agora</a>
		{/if}
	</section>

	{#if data.provedores.length || data.vinculos.length}
		<section class="bloco">
			<h2>Entrar com Google ou GitHub</h2>
			<p class="ajuda">
				Ligue uma conta para entrar sem digitar a senha. Com 2FA ativo, o código continua sendo
				pedido. Usamos só o identificador da conta e o e-mail verificado.
			</p>
			{#if data.ligado}
				<p class="ok" role="status">
					Conta do {data.vinculos.find((v) => v.provedor === data.ligado)?.rotulo ?? data.ligado}
					ligada.
				</p>
			{/if}
			{#each data.provedores as p (p.nome)}
				{#if vinculoDe(p.nome)}
					<form method="POST" action="?/desligar" class="linha">
						<input type="hidden" name="provedor" value={p.nome} />
						<span>
							{p.rotulo}: ligada{vinculoDe(p.nome)?.email ? ` (${vinculoDe(p.nome)?.email})` : ''} em
							{formatarData(vinculoDe(p.nome)?.criado_em.slice(0, 10) ?? '')}
						</span>
						<button type="submit" class="link">Desligar</button>
					</form>
				{:else}
					<form method="POST" action="?/ligar" class="linha">
						<input type="hidden" name="provedor" value={p.nome} />
						<input
							name="senha"
							type="password"
							placeholder="Senha"
							autocomplete="current-password"
							required
						/>
						{#if u.totp_ativo}
							<input
								name="codigo"
								inputmode="numeric"
								placeholder="Código do app"
								autocomplete="one-time-code"
								required
							/>
						{/if}
						<button type="submit">Ligar {p.rotulo}</button>
					</form>
				{/if}
			{/each}
			{#if msg('ligar')?.erro}<p class="erro" role="alert">{msg('ligar')?.erro}</p>{/if}
			{#if msg('ligar')?.ok}<p class="ok" role="status">{msg('ligar')?.ok}</p>{/if}
		</section>
	{/if}

	<section class="bloco">
		<h2>Trocar senha</h2>
		<form method="POST" action="?/senha" class="coluna">
			<input type="hidden" name="email" value={u.email} autocomplete="username" />
			<input
				name="senha_atual"
				type="password"
				placeholder="Senha atual"
				autocomplete="current-password"
				required
			/>
			<input
				name="senha_nova"
				type="password"
				placeholder="Senha nova (15 a 128 caracteres)"
				minlength="15"
				maxlength="128"
				autocomplete="new-password"
				required
			/>
			<input
				name="confirmacao"
				type="password"
				placeholder="Repita a senha nova"
				minlength="15"
				maxlength="128"
				autocomplete="new-password"
				required
			/>
			<button type="submit">Trocar senha</button>
		</form>
		{#if msg('senha')?.erro}<p class="erro" role="alert">{msg('senha')?.erro}</p>{/if}
		{#if msg('senha')?.ok}<p class="ok" role="status">{msg('senha')?.ok}</p>{/if}
	</section>

	<section class="bloco perigo">
		<h2>Excluir conta</h2>
		<p class="ajuda">
			Apaga a conta, as sessões, os códigos de recuperação e as contas ligadas. Não dá para
			desfazer. Baixe seus dados antes, se quiser.
		</p>
		<form method="POST" action="?/excluir" class="coluna">
			<input
				name="senha"
				type="password"
				placeholder="Senha"
				autocomplete="current-password"
				required
			/>
			{#if u.totp_ativo}
				<input
					name="codigo"
					inputmode="numeric"
					placeholder="Código do app"
					autocomplete="one-time-code"
					required
				/>
			{/if}
			<input name="confirmo" placeholder="Digite EXCLUIR" autocomplete="off" required />
			<button type="submit" class="perigo">Excluir minha conta</button>
		</form>
		{#if msg('excluir')?.erro}<p class="erro" role="alert">{msg('excluir')?.erro}</p>{/if}
	</section>
</section>

<script lang="ts">
	import { resolve } from '$app/paths';
	import { formatarData, formatarDataHora } from '../../../lib/painel';
	import type { PageProps } from './$types';

	let { data, form }: PageProps = $props();
</script>

<svelte:head>
	<title>Membros · Pan-Pan Zero</title>
</svelte:head>

<section class="container conta-ui">
	<p class="eyebrow">Minha conta · <a href={resolve('/conta')}>voltar</a></p>
	<h1>Membros e convites</h1>
	<p class="ajuda">
		As contas são criadas por convite. O link vale uma vez, por 7 dias. Com o e-mail configurado,
		ele vai direto para a pessoa; senão, envie pelo canal que preferir. Quem tem o link cria a
		conta, então não o publique.
	</p>

	{#if form?.erro}<p class="erro" role="alert">{form.erro}</p>{/if}
	{#if form && 'url' in form && form.url}
		<div class="bloco destaque" role="status">
			<p>
				Link de {form.acao} para <strong>{form.email}</strong> (vale até
				{formatarDataHora(form.expira_em)}).
				{form.enviado
					? 'Enviamos o link por e-mail. Se a pessoa não receber, copie e envie você mesmo:'
					: 'O e-mail não foi enviado (não configurado ou falhou). Copie e envie pelo canal que preferir:'}
			</p>
			<input class="link-gerado" readonly value={form.url} aria-label="Link gerado" />
		</div>
	{/if}
	{#if form && 'removido' in form}
		<p class="ok" role="status">Conta {form.removido} removida.</p>
	{/if}

	<form method="POST" action="?/convidar" class="bloco linha">
		<input name="email" type="email" placeholder="e-mail da pessoa" required />
		<select name="papel">
			<option value="membro">Membro</option>
			<option value="dono">Dono (2FA obrigatório)</option>
		</select>
		<button type="submit">Gerar convite</button>
	</form>

	<div class="rolagem">
		<table>
			<thead>
				<tr>
					<th>Pessoa</th><th>Papel</th><th>2FA</th><th>Desde</th><th>Último acesso</th><th></th>
				</tr>
			</thead>
			<tbody>
				{#each data.membros as m (m.email)}
					<tr>
						<td><strong>{m.nome}</strong><br /><span class="ajuda">{m.email}</span></td>
						<td>{m.papel}</td>
						<td>{m.totp_ativo ? 'ativo' : '—'}</td>
						<td>{formatarData(m.criado_em.slice(0, 10))}</td>
						<td>{m.ultimo_acesso_em ? formatarDataHora(m.ultimo_acesso_em) : '—'}</td>
						<td class="acoes">
							{#if m.email !== data.eu}
								<form method="POST" action="?/redefinir">
									<input type="hidden" name="email" value={m.email} />
									<button type="submit" class="link">Redefinir acesso</button>
								</form>
								<form method="POST" action="?/remover">
									<input type="hidden" name="email" value={m.email} />
									<button type="submit" class="link perigo">Remover</button>
								</form>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</section>

<style>
	.destaque {
		border-color: var(--panpan);
	}
	.link-gerado {
		width: 100%;
		font-family: var(--mono);
		font-size: 0.85rem;
	}
	.rolagem {
		overflow-x: auto;
		margin-top: 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius);
	}
	table {
		width: 100%;
		border-collapse: collapse;
		font-size: 0.9rem;
	}
	th,
	td {
		text-align: left;
		padding: 0.6rem 0.8rem;
		border-bottom: 1px solid var(--line);
		vertical-align: top;
	}
	th {
		color: var(--muted);
		font-weight: 500;
		font-size: 0.8rem;
	}
	.acoes {
		display: flex;
		gap: 0.9rem;
		flex-wrap: wrap;
	}
</style>

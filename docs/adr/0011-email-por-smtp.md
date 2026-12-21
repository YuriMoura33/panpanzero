# ADR 0011: E-mail por SMTP, com o Amazon SES

- **Status:** aceito
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33
- **Relacionadas:** [ADR 0003](0003-stack-e-portabilidade.md), [ADR 0008](0008-contas-por-convite.md)

## Contexto

Até aqui o dono copiava os links de convite e de redefinição e os enviava por conta própria. O dono decidiu que o sistema envie, por e-mail: convites, redefinição de acesso, avisos de segurança da conta e, numa segunda etapa, os alertas Mayday/Pan-Pan. O provedor escolhido é o Amazon SES, pelo custo baixo; o remetente é `no-reply@panpanzero.com.br`.

## Decisão

1. **SMTP padrão, não a API da AWS.** O backend usa `smtplib` com TLS obrigatório (STARTTLS na 587, TLS direto na 465). Trocar de provedor é trocar variáveis no `.env`, como pede a portabilidade da ADR 0003.
2. **Opcional.** Sem `PANPAN_SMTP_HOST`, usuário e senha, nada é enviado e tudo funciona como antes: a tela mostra o link para copiar.
3. **Convites e redefinição** são enviados na hora, e a resposta diz se o servidor aceitou (`email_enviado`). Se o envio falhar, o convite continua válido e o link aparece para copiar.
4. **Avisos de segurança** vão em segundo plano, depois da resposta: senha trocada, 2FA ativado, códigos de recuperação novos, conta do Google ou GitHub ligada ou desligada, conta excluída ou removida.
5. **Texto simples**, sem imagens, links de rastreamento nem pixel de abertura. Cabeçalho `Auto-Submitted: auto-generated`.
6. **Logs sem dados pessoais.** Uma falha registra só o tipo de erro, nunca o destinatário, o conteúdo ou a senha SMTP.
7. **Bounces e reclamações** ficam com a lista de supressão da conta do SES, ativa por padrão para contas novas (rejeições permanentes e reclamações). O pedido de saída do sandbox declara esse processo.
8. **Alertas Mayday/Pan-Pan** ficam para um PR próprio, com inscrição explícita e descadastro em um clique.

## Consequências

- Sem configurar o SES nada muda, e a CI não depende de rede.
- No sandbox do SES só dá para enviar a endereços verificados (no máximo 200 por dia e 1 por segundo). Para enviar a qualquer pessoa, o dono pede a saída do sandbox, e o pedido pede a URL do site: na prática, depois da publicação.
- Os e-mails dependem de o domínio estar autenticado (DKIM, MAIL FROM próprio e DMARC), configurado no DNS do Registro.br.

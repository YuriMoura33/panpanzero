# E-mail com o Amazon SES

Passo a passo para o Pan-Pan Zero enviar convites, redefinições de acesso e avisos de segurança pelo Amazon SES na região de São Paulo (`sa-east-1`). Decisão: [ADR 0011](../adr/0011-email-por-smtp.md). Base: [documentação do SES](https://docs.aws.amazon.com/ses/latest/dg/), lida em 21/12/2026.

Tudo aqui é feito por você, na sua conta da AWS e no Registro.br. Nenhuma senha ou chave vai para o repositório ou para o chat.

## 1. Conta e região

1. Crie a conta da AWS e ative a verificação em duas etapas no usuário raiz.
2. Abra o console do **Amazon SES** e escolha a região **South America (São Paulo) `sa-east-1`** no canto superior. Identidades, credenciais e o sandbox são **por região**: tudo abaixo precisa ser feito nela.

## 2. Verificar o domínio (DKIM)

1. **Identities → Create identity → Domain**: `panpanzero.com.br`. Deixe o **Easy DKIM** com chave RSA de 2048 bits (o padrão).
2. O SES mostra **três registros CNAME**. No painel do Registro.br, na edição da zona DNS de `panpanzero.com.br`, crie os três exatamente como aparecem. O nome tem a forma `<token>._domainkey.panpanzero.com.br` e o valor termina em `.amazonses.com`. Não altere a parte `_domainkey`.
3. Quando o SES encontrar os três registros, a identidade fica **Verified**. Verificado o domínio, qualquer endereço dele, como `no-reply@panpanzero.com.br`, pode ser remetente.

## 3. MAIL FROM próprio (SPF)

Sem isso, o SES usa um subdomínio de `amazonses.com` no envelope, e o SPF não fica alinhado com o seu domínio.

1. Na identidade do domínio: **Custom MAIL FROM domain → Edit**, com `envio.panpanzero.com.br`. Em **Behavior on MX failure**, deixe "Use default MAIL FROM domain".
2. No Registro.br, crie para `envio.panpanzero.com.br`:
   - **MX**, prioridade 10: `feedback-smtp.sa-east-1.amazonses.com`. Só um registro MX.
   - **TXT**: `v=spf1 include:amazonses.com ~all`
3. Esse subdomínio serve só para isso: não use para enviar ou receber outros e-mails.

## 4. DMARC

Crie um TXT em `_dmarc.panpanzero.com.br`, começando em modo de observação:

```
v=DMARC1; p=none
```

Depois de algumas semanas sem problemas, passe para `p=quarantine` e, por fim, `p=reject`, como recomenda a AWS. Não use `aspf=s` (SPF estrito), porque ele impede o alinhamento com o SES.

## 5. Credenciais SMTP

1. No SES: **SMTP settings → Create SMTP credentials**. O console cria um usuário IAM só para isso.
2. Clique em **Show** e copie o usuário e a senha SMTP: a senha não aparece de novo. Guarde os dois no seu gerenciador de senhas.
3. As credenciais SMTP **não são** as chaves de acesso da AWS e valem só para `sa-east-1`.

## 6. Configurar o servidor

No `deploy/.env` do servidor:

```
PANPAN_SMTP_HOST=email-smtp.sa-east-1.amazonaws.com
PANPAN_SMTP_PORTA=587
PANPAN_SMTP_USUARIO=<usuário SMTP>
PANPAN_SMTP_SENHA=<senha SMTP>
PANPAN_EMAIL_REMETENTE=Pan-Pan Zero <no-reply@panpanzero.com.br>
PANPAN_EMAIL_CONTATO=<e-mail de contato do projeto>
```

A porta 587 usa STARTTLS; a 465, TLS direto. As duas funcionam. Reinicie a API (`docker compose up -d api`).

## 7. Testar no sandbox

Toda conta começa no **sandbox**: só envia para endereços verificados, no máximo 200 por dia e 1 por segundo.

1. Em **Identities**, verifique também o **seu e-mail pessoal** (o SES manda um link de confirmação).
2. No Pan-Pan Zero, em Minha conta → Membros, convide esse endereço. A tela deve dizer "Enviamos o link por e-mail".

## 8. Sair do sandbox

Quando o site estiver publicado:

1. No painel do SES: **Get set up → Request production access**.
2. Tipo: **Transactional**. URL do site: `https://panpanzero.com.br`. Idioma: inglês.
3. Descreva o uso: convites, redefinição de acesso e avisos de segurança para contas criadas por convite; só para quem pediu; bounces e reclamações tratados pela lista de supressão da conta.
4. A AWS responde em até 96 horas. Enquanto o pedido está em análise, ele não pode ser editado.

## 9. Bounces e reclamações

Contas novas do SES já usam a **lista de supressão da conta** para rejeições permanentes e reclamações: o SES deixa de enviar para esses endereços. Confira em **Configuration → Suppression list** que as duas opções estão ativas.

## 10. Conferir o descadastro em um clique

Os alertas Mayday/Pan-Pan levam os cabeçalhos `List-Unsubscribe` e `List-Unsubscribe-Post` (ADR 0012). Para o Gmail e outros provedores mostrarem o botão de descadastro, a assinatura DKIM precisa cobrir esses cabeçalhos. No primeiro alerta que receber, abra o original da mensagem e confira se `List-Unsubscribe` aparece na lista `h=` do cabeçalho `DKIM-Signature`.

## Custo

O plano padrão cobra por mensagem enviada, sem taxa fixa. Para o volume de convites e avisos de uma instalação pequena, o custo esperado é de centavos de dólar por mês. Confira o preço atual na [página de preços do SES](https://aws.amazon.com/ses/pricing/).

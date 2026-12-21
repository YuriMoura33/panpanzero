# Registro dos domínios do Pan-Pan Zero

> Guia do mantenedor. Login, dados pessoais e pagamento são feitos **só pelo mantenedor**. Fontes: páginas oficiais do Registro.br e da Cloudflare, lidas em 19/12/2026.

| Domínio | Papel | Onde registrar | Custo |
|---|---|---|---|
| `panpanzero.com.br` | **Principal** (site, API, e-mail transacional) | Registro.br | R$ 40,00/ano (R$ 184,00 por 5 anos) |
| `panpanzero.com` | **Proteção** contra imitação; redireciona para o principal | Cloudflare Registrar | Preço do registro sem margem, mostrado no checkout |

Os dois estavam livres em 19/12/2026 (consulta RDAP). Isso não reserva nada: registre o quanto antes.

---

## 1. `panpanzero.com.br` no Registro.br

**Pré-requisitos (regras do Registro.br):** pessoa física maior de idade com CPF, ou CNPJ, e contato no Brasil.

1. Acesse **https://registro.br** e confira que o endereço é exatamente esse, com cadeado. O próprio Registro.br alerta sobre cobranças falsas em seu nome.
2. Clique em **Acessar conta** e crie a conta com **seus dados reais**. O Registro.br exige nome verdadeiro, porque é assim que se recupera a conta.
3. **Ative o Token (verificação em duas etapas)** antes de registrar: em **Segurança**, use **Cadastrar Token** (aplicativo autenticador) ou **Cadastrar Novo Token Físico** (FIDO2/U2F). Guarde os **10 códigos de recuperação** impressos ou num cofre de senhas. Para um projeto de segurança, perder o domínio seria grave.
4. Pesquise `panpanzero.com.br` e confirme a mensagem **"Domínio disponível para registro"**.
5. Titular: **seu CPF**.
6. **Servidores DNS:** deixe em branco por enquanto. Assim o domínio é ativado em até 5 minutos com os servidores DNS do próprio Registro.br, e depois eu te passo os registros (DKIM do SES e apontamento para a Oracle).
7. Escolha o período (sugestão: **5 anos, R$ 184,00**, para não correr risco de esquecer a renovação) e pague por Pix, cartão Visa/Mastercard ou boleto.
8. Me avise quando o domínio aparecer como **publicado**.

---

## 2. `panpanzero.com` na Cloudflare (proteção)

**Antes de comprar, saiba (FAQ oficial da Cloudflare Registrar):**
- Ela vende pelo **preço do registro e da ICANN, sem margem**, e **não há reembolso** de registro ou renovação.
- O domínio **precisa usar o DNS da Cloudflare**. Isso não atrapalha: o SES configura o DKIM sozinho na Cloudflare.
- A ICANN exige **confirmar o e-mail do titular**. Sem isso, o domínio fica suspenso.
- A renovação automática é tentada uns 30 dias antes de vencer.

**Passos:**
1. Crie a conta em **https://dash.cloudflare.com** e **ative a autenticação em dois fatores** em *My Profile → Authentication*.
2. Vá em **Domain Registration → Register Domains** e pesquise `panpanzero.com`.
3. **Confira o preço do 1º ano e o da renovação** no checkout. Se achar caro, pule este domínio; ele é só proteção.
4. Preencha os dados de contato e confira na tela quais dados ficam visíveis no WHOIS público. Não verifiquei essa política na documentação.
5. Ative a **renovação automática**.
6. Pague e **confirme o e-mail de verificação da ICANN** que chega em seguida.
7. Me avise. Eu configuro o redirecionamento de `panpanzero.com` para `panpanzero.com.br`.

---

## 3. O que eu faço depois (com o seu OK)

Os registros para a VM (A e CAA) estão no [guia de publicação](publicacao-oracle.md), passo 5.

- Em `panpanzero.com.br`: registros DKIM (3 CNAMEs) e SPF/DMARC do Amazon SES; registros A/AAAA para a VM da Oracle; registro CAA autorizando só a autoridade de certificação que o Caddy usar.
- Em `panpanzero.com`: redirecionamento permanente para `panpanzero.com.br`, e SPF/DMARC "não envio e-mail" para ninguém usar esse domínio em phishing.
- Avaliar o **DNSSEC** nos dois domínios.

## 4. Nunca compartilhe comigo

Senhas, códigos do token, códigos de recuperação ou dados de cartão. Quando eu precisar mexer no DNS, você mesmo cria os registros que eu indicar ou gera um **token de API com permissão só de DNS**, que pode ser revogado depois.

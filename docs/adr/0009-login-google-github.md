# ADR 0009: Entrar com Google e GitHub, só em contas já existentes

- **Status:** aceito
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33

## Contexto

O [ADR 0008](0008-contas-por-convite.md) criou as contas por convite, com 2FA obrigatório para o dono. O segundo passo do login é entrar com Google e GitHub, os provedores escolhidos pelo mantenedor. O cadastro continua só por convite.

## Decisão

### O provedor só abre contas que já existem
- O Google e o GitHub **não criam contas**. Eles servem para entrar numa conta já criada por convite.
- A pessoa liga o provedor em **Minha conta**, informando a senha (e o código, se tiver 2FA). Assim, quem rouba uma sessão aberta não consegue ligar uma conta própria para manter o acesso.
- A conta é achada pelo **identificador estável** do provedor: `sub` no Google, `id` no GitHub. **Nunca pelo e-mail**, que pode mudar ou ser reaproveitado (o Google diz para usar `sub` e não o e-mail). Por isso não há "ligação automática" por e-mail igual.
- Cada conta externa liga a um usuário só, e cada usuário tem no máximo uma conta por provedor.
- **O 2FA continua valendo:** quem tem 2FA ativo precisa do código depois do provedor. O dono, que é obrigado a ter 2FA, sempre passa pelas duas etapas.

### Fluxo (authorization code)
1. O site pede à API um endereço de autorização. A API gera `state` (256 bits), verificador PKCE e `nonce`, e guarda o pedido por **10 minutos**, com o verificador cifrado (Fernet, a mesma chave do 2FA).
2. O site grava o `state` num cookie HttpOnly restrito ao caminho `/entrar/oauth` e redireciona para o provedor. O redirecionamento só aceita `accounts.google.com` e `github.com` em produção.
3. No retorno, o site confere se o `state` da URL é o mesmo do cookie deste navegador e manda o código para a API.
4. A API apaga o pedido antes de qualquer outra coisa (**uso único**, mesmo se der erro) e troca o código usando o client secret e o verificador PKCE (`S256`).
   - **Google:** escopos `openid email profile`. O ID token chega direto do Google, por HTTPS e autenticado com o client secret; nesse caso a documentação do Google dispensa conferir a assinatura. Conferimos mesmo assim emissor, audiência, validade e `nonce`.
   - **GitHub:** escopo `user:email` (nada de repositórios) e `allow_signup=false`. Lemos `GET /user` (id) e `GET /user/emails` (só o e-mail principal verificado).
5. O token do provedor é usado só para ler a identidade e **descartado**. Não guardamos tokens de acesso.

### Endereço de retorno fixo
- A API monta o retorno a partir de `PANPAN_SITE_URL`: `<site>/entrar/oauth/<provedor>/retorno`. O navegador não escolhe para onde voltar.

### Configuração
- Cada provedor aparece só quando `PANPAN_<PROVEDOR>_CLIENT_ID` e `PANPAN_<PROVEDOR>_CLIENT_SECRET` estão definidos. Sem eles, o login por senha funciona igual.
- Para testar sem internet, `PANPAN_OAUTH_SIMULADO_URL` troca os endereços dos provedores por um simulador local. **É ignorado em produção.**
- Nenhuma dependência nova: as chamadas usam o cliente HTTP que o projeto já tem. O Authlib, cogitado no planejamento, não foi necessário.

### Dados pessoais (LGPD)
- Do provedor guardamos só: o identificador da conta, o e-mail verificado (para mostrar em Minha conta) e a data.
- Os vínculos entram na exportação de dados e são apagados ao excluir a conta.
- **Redefinir o acesso também desliga os provedores**, porque a conta ligada pode ser a causa do problema.

## Consequências

- Quem quiser entrar com Google ou GitHub precisa antes entrar uma vez com senha. É o preço de manter o cadastro só por convite.
- O mantenedor precisa criar e manter dois apps OAuth ([passo a passo](../operacao/login-google-github.md)). O client secret do Google só aparece uma vez na criação.
- Pendências antes de publicar o app do Google em produção: página de política de privacidade (o Google pede o link para apps externos) e conferir as regras de marca do botão "Entrar com Google".

## Referências

- Google: OpenID Connect (developers.google.com/identity/openid-connect/openid-connect) e OAuth 2.0 para aplicativos de servidor.
- GitHub: Authorizing OAuth apps e Scopes for OAuth apps (docs.github.com).
- RFC 6749 (OAuth 2.0), RFC 7636 (PKCE) e RFC 9700 (OAuth 2.0 Security Best Current Practice).

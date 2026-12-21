# Entrar com Google e GitHub: como criar os apps OAuth

Opcional. Sem esta configuração, o login por e-mail e senha funciona normalmente. Decisões de segurança: [ADR 0009](../adr/0009-login-google-github.md).

> **Os client secrets são senhas.** Vão só no `deploy/.env` do servidor e no seu gerenciador de senhas. Nunca no repositório, em issues, em prints ou em mensagens.

Os endereços abaixo usam `https://panpanzero.com.br`. Se o site tiver outro endereço, troque em todos os lugares, inclusive em `PUBLIC_ORIGIN`.

## GitHub

1. No GitHub, vá em **Settings → Developer settings → OAuth Apps → New OAuth App**.
2. Preencha:
   - **Application name:** `Pan-Pan Zero`
   - **Homepage URL:** `https://panpanzero.com.br`
   - **Authorization callback URL:** `https://panpanzero.com.br/entrar/oauth/github/retorno`
   - **Enable Device Flow:** deixe desmarcado.
3. Clique em **Register application**.
4. Na página do app, copie o **Client ID** e gere um **client secret**. Guarde os dois no gerenciador de senhas.

O Pan-Pan Zero pede só o escopo `user:email`: lê o identificador da conta e o e-mail principal verificado. Nenhum acesso a repositórios.

## Google

1. Abra o Google Auth Platform: `https://console.developers.google.com/auth/clients`. Se pedir, crie um projeto (por exemplo, `panpanzero`).
2. **Branding:** nome do app (`Pan-Pan Zero`), e-mail de suporte, contato do desenvolvedor e o domínio autorizado `panpanzero.com.br`. Para publicar para qualquer pessoa, o Google também pede os links da página inicial e da política de privacidade.
3. **Audience:** escolha **External**.
   - Em **Testing**, só entram até 100 usuários de teste cadastrados.
   - Como o Pan-Pan Zero pede só `openid`, `email` e `profile`, a documentação do Google diz que esses logins não precisam da lista de usuários de teste e não expiram em 7 dias.
   - Para liberar a qualquer conta Google, use **Publish app**. Sem a verificação da marca, a tela de consentimento mostra só o domínio do app, não o nome nem o logo.
4. **Clients → Create client:** tipo **Web application**, nome `Pan-Pan Zero`.
   - **Authorized redirect URIs:** `https://panpanzero.com.br/entrar/oauth/google/retorno`
   - Não precisa de "Authorized JavaScript origins": o login passa pelo servidor.
5. Clique em **Create** e copie **na hora** o Client ID e o client secret. O Google mostra o secret completo só nesse momento.

Observações:
- O endereço de retorno precisa ser **idêntico**, letra por letra, sem barra no final.
- O Google apaga clientes sem uso por seis meses.

## Configurar o servidor

Em `deploy/.env`:

```ini
PUBLIC_ORIGIN=https://panpanzero.com.br
PANPAN_GOOGLE_CLIENT_ID=<client id do Google>
PANPAN_GOOGLE_CLIENT_SECRET=<client secret do Google>
PANPAN_GITHUB_CLIENT_ID=<client id do GitHub>
PANPAN_GITHUB_CLIENT_SECRET=<client secret do GitHub>
```

Depois, `docker compose up -d api`. Os botões aparecem em **Entrar** e em **Minha conta**.

## Como cada pessoa passa a usar

1. Entra com e-mail e senha.
2. Em **Minha conta → Entrar com Google ou GitHub**, informa a senha (e o código, se tiver 2FA) e clica em **Ligar**.
3. Daí em diante, pode usar **Entrar com Google** ou **Entrar com GitHub**. Quem tem 2FA continua digitando o código.

## Desenvolvimento local

Para testar sem criar apps reais, a API aceita um simulador local em `PANPAN_OAUTH_SIMULADO_URL` (só fora de produção). Também dá para criar apps de desenvolvimento separados, com o retorno em `http://localhost:5173/entrar/oauth/<provedor>/retorno` e `PANPAN_SITE_URL=http://localhost:5173`.

## Trocar ou revogar um secret

- **GitHub:** gere um secret novo na página do app, atualize o `.env`, reinicie a API e apague o antigo.
- **Google:** o cliente aceita até dois secrets ao mesmo tempo, o que permite trocar sem derrubar o login. Crie o novo, atualize o `.env`, reinicie e desative o antigo.

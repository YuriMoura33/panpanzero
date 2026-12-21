# Contas: primeiro dono, convites e recuperação

As contas do Pan-Pan Zero são criadas **por convite**. Decisões e detalhes de segurança: [ADR 0008](../adr/0008-contas-por-convite.md).

## 1. Antes de subir em produção

Gere a chave que cifra os segredos de 2FA e coloque em `deploy/.env`:

```sh
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

```ini
PANPAN_ENVIRONMENT=production
PANPAN_CHAVE_SECRETA=<a chave gerada>
```

- Em produção, a API **não sobe** sem essa chave.
- **Guarde uma cópia fora do servidor** (no seu gerenciador de senhas). Se a chave se perder, o 2FA de todos para de funcionar e cada pessoa precisa de um link de redefinição.
- Nunca coloque a chave no repositório nem em mensagens.

## 2. Criar o primeiro dono

No servidor, com o Compose rodando:

```sh
docker compose exec api panpanzero-admin criar-dono voce@exemplo.com --site https://panpanzero.com.br
```

O comando imprime um link de uso único (vale 7 dias). Abra-o no navegador, escolha a senha e ative a verificação em duas etapas, que é obrigatória para o dono. Guarde os 10 códigos de recuperação.

Em desenvolvimento, sem Docker: `panpanzero-admin criar-dono voce@exemplo.com` (o link aponta para `http://localhost:5173`).

## 3. Convidar pessoas

Em **Minha conta → Membros e convites**, informe o e-mail e o papel. O site mostra um link de uso único (7 dias), preso àquele e-mail. Envie pelo canal que preferir. Quem tiver o link cria a conta, então não o publique.

## 4. Quando alguém perde a senha ou o celular

- **Membro:** em **Membros e convites**, clique em **Redefinir acesso** e envie o link (vale 24 horas). A pessoa cria uma senha nova; o 2FA dela é desativado, as contas do Google e do GitHub ligadas são desligadas e todas as sessões são encerradas.
- **Dono sem acesso:** use os códigos de recuperação no login. Se também os perdeu, no servidor:

```sh
docker compose exec api panpanzero-admin redefinir-acesso voce@exemplo.com --site https://panpanzero.com.br
```

## 5. Entrar com Google ou GitHub

Opcional. Depois de criar os apps OAuth ([passo a passo](login-google-github.md)), cada pessoa pode ligar a própria conta do Google ou do GitHub em **Minha conta** e passar a entrar com ela. O provedor não cria contas: o cadastro continua só por convite.

## 6. Modo pessoal

O dono, logado com 2FA, também consulta o VirusTotal e o AbuseIPDB na página **Analisar indicador**, com as próprias chaves. Membros não usam o modo pessoal. Passo a passo: [modo-pessoal.md](modo-pessoal.md).

## 7. E-mail

Com o SMTP configurado ([passo a passo do Amazon SES](email-ses.md)), convites e links de redefinição vão direto para a pessoa, e cada conta recebe avisos de segurança (senha trocada, 2FA ativado, códigos novos, Google ou GitHub ligado ou desligado, conta excluída). Sem SMTP, a tela mostra o link para você copiar, como antes.

## 8. Alertas por e-mail

Cada pessoa escolhe em **Minha conta → Alertas por e-mail**: não receber, só Mayday (falha nova já usada por ransomware) ou Mayday e Pan-Pan (também decisão SSVC Act no perfil dela). O envio acontece logo após cada coleta, e cada falha é avisada uma vez. Todo e-mail tem descadastro em um clique e um link para sair. Decisão completa no [ADR 0012](../adr/0012-alertas-por-email.md).

Na publicação, o proxy precisa encaminhar `/v1/*` para a API: é por lá que o provedor de e-mail confirma o descadastro em um clique.

## 9. Dados de cada pessoa (LGPD)

Cada pessoa pode, em **Minha conta**, baixar todos os dados guardados sobre ela (JSON) e excluir a própria conta. O último dono não pode se excluir: convide outro dono antes.

# Publicação na Oracle Cloud (Always Free)

Passo a passo para colocar o Pan-Pan Zero no ar em `https://panpanzero.com.br`. Decisões: [ADR 0013](../adr/0013-publicacao-oracle.md).

**Nunca cole no chat, em issues ou no repositório:** a chave de API da Oracle, a chave SSH privada, o `deploy/.env` ou o `terraform.tfvars`.

## 1. Conta da Oracle (você)

1. Crie a conta em oracle.com/cloud/free. A **região inicial (home region)** não pode ser trocada depois, e o Always Free só vale nela. Para o Brasil, `sa-saopaulo-1` (São Paulo) é a escolha natural.
2. Ative a verificação em duas etapas da conta.

## 2. Chave de API para o OpenTofu (você)

1. No console, abra o seu perfil e procure **API keys → Add API key**. Gere o par de chaves e baixe a chave privada.
2. O console mostra um trecho de configuração. Salve-o em `~/.oci/config` (no Windows, `C:\Users\<você>\.oci\config`) e ajuste `key_file` para o caminho da chave baixada.
3. Guarde a chave privada só nessa pasta e no gerenciador de senhas.

O OpenTofu lê o perfil `DEFAULT` desse arquivo. Para usar outro perfil, defina `OCI_CONFIG_FILE_PROFILE`.

## 3. Chave SSH (você)

```powershell
ssh-keygen -t ed25519 -C panpanzero
```

A pública fica em `C:\Users\<você>\.ssh\id_ed25519.pub`. É ela que vai para o `terraform.tfvars`.

## 4. Criar a infraestrutura

```powershell
cd deploy/oci
copy terraform.tfvars.example terraform.tfvars
```

Preencha o `terraform.tfvars`:
- `regiao`;
- `tenancy_ocid` (aparece no próprio `~/.oci/config`);
- `chave_ssh_publica` (o conteúdo do `.pub`);
- `ip_administrador`: o seu IP público seguido de `/32`. O SSH só aceita esse endereço; se o seu IP mudar, atualize e rode `tofu apply` de novo.

```powershell
tofu init
tofu plan
tofu apply
```

- Confira no `plan` que só aparecem recursos `panpanzero` e a VM `VM.Standard.A1.Flex` com 2 OCPU e 12 GB.
- No fim, o `apply` mostra `ip_publico` e o comando `ssh`.
- **"Out of host capacity":** a Oracle está sem máquinas gratuitas naquele momento. Tente de novo mais tarde.
- **Imagem não encontrada:** se a Oracle não tiver o Ubuntu da variável `ubuntu_versao` para ARM, troque o valor.
- **Guarde o `terraform.tfstate`.** Ele fica em `deploy/oci/`, fora do Git, e é o que permite alterar ou apagar a infraestrutura depois. Faça uma cópia junto com o gerenciador de senhas.

## 5. DNS (você)

Use o `ip_publico` do passo anterior.

**`panpanzero.com.br`, no painel do Registro.br (edição da zona DNS):**

| Nome | Tipo | Valor |
|---|---|---|
| (vazio, o próprio domínio) | A | `ip_publico` |
| `www` | A | `ip_publico` |
| (vazio) | CAA | `0 issue "letsencrypt.org"` |

**`panpanzero.com`, na Cloudflare:** registros A de `@` e de `www` para o `ip_publico`, com o proxy **desligado** ("DNS only"). Assim o Caddy emite o certificado e faz o redirecionamento.

Confira antes de seguir:

```powershell
nslookup panpanzero.com.br 1.1.1.1
```

## 6. Preparar o servidor

```powershell
ssh ubuntu@<ip_publico>
```

No servidor:

```sh
cloud-init status --wait
sudo iptables -L INPUT -n --line-numbers
```

- O `cloud-init` deve terminar com `status: done`. Se você entrou rápido demais e o grupo `docker` ainda não vale para a sua sessão, saia e entre de novo.
- No `iptables`, a regra que aceita as portas 80 e 443 precisa aparecer **antes** de qualquer `REJECT`.

## 7. Publicar as imagens e torná-las públicas (você, uma vez)

1. Depois do merge deste PR, a CI publica `panpanzero-backend` e `panpanzero-frontend` em github.com/YuriMoura33?tab=packages.
2. Em cada pacote, abra **Package settings → Change visibility → Public**. O GHCR cria os pacotes como privados, e sem isso o servidor não consegue baixar as imagens.
3. A versão a publicar é a tag `sha-xxxxxxx` (os 7 primeiros caracteres do commit).

## 8. Configurar o `.env` no servidor

```sh
cd /opt/panpanzero/deploy
cp .env.example .env
chmod 600 .env
docker run --rm ghcr.io/yurimoura33/panpanzero-backend:sha-xxxxxxx \
  python -c "import secrets; from cryptography.fernet import Fernet; print(secrets.token_urlsafe(32)); print(Fernet.generate_key().decode())"
```

A primeira linha é a senha do banco e a segunda, a chave do servidor. Edite o `.env` (por exemplo, com `nano .env`):

```ini
POSTGRES_PASSWORD=<primeira linha>
PANPAN_ENVIRONMENT=production
PANPAN_CHAVE_SECRETA=<segunda linha>
PUBLIC_ORIGIN=https://panpanzero.com.br
PANPAN_EMAIL_CONTATO=<seu e-mail de contato>
```

Guarde a senha do banco e a chave do servidor no gerenciador de senhas. As variáveis do SMTP, do Google, do GitHub e do modo pessoal podem ficar para depois.

## 9. Subir

```sh
/opt/panpanzero/deploy/producao/atualizar.sh sha-xxxxxxx
```

Na primeira vez, o Caddy leva alguns segundos para emitir os certificados. Depois, abra `https://panpanzero.com.br` e crie o primeiro dono, como em [contas.md](contas.md):

```sh
cd /opt/panpanzero/deploy
docker compose -f compose.yaml -f compose.producao.yaml exec api \
  panpanzero-admin criar-dono <seu e-mail> --site https://panpanzero.com.br
```

## 10. Atualizar para uma versão nova

Depois de cada merge, espere o workflow **Publicar imagens** terminar e rode de novo, com a tag nova:

```sh
/opt/panpanzero/deploy/producao/atualizar.sh sha-yyyyyyy
```

Para conferir que a imagem foi montada pela CI deste repositório:

```powershell
gh attestation verify oci://ghcr.io/yurimoura33/panpanzero-backend:sha-yyyyyyy -R YuriMoura33/panpanzero
```

## 11. Pendências conhecidas

- **Backup do banco:** configure logo depois de subir, seguindo [backup.md](backup.md).
- **VM ociosa:** a Oracle pode recuperar VMs Always Free que fiquem 7 dias abaixo de 20% de uso. Veja o ADR 0013.
- **Saída do sandbox do SES:** agora que o site tem endereço, já dá para pedir ([email-ses.md](email-ses.md), passo 8).

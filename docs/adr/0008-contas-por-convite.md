# ADR 0008: Contas por convite, com 2FA obrigatório para o dono

- **Status:** aceito (o login com Google e GitHub está no [ADR 0009](0009-login-google-github.md))
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33

## Contexto

O login está no MVP. Ele serve para guardar preferências (como o perfil SSVC) e, depois, para o modo pessoal, em que o dono da instalação usa as próprias chaves de API (VirusTotal, AbuseIPDB). As visões públicas continuam abertas sem login.

Decisões do mantenedor:

1. **Cadastro só por convite.** Ninguém cria conta sozinho.
2. **2FA obrigatório só para o dono**; opcional para os demais.
3. **Entrega em três PRs:** (1) contas com e-mail e senha, sessão, 2FA, exportar e excluir; (2) Google e GitHub; (3) modo pessoal.

## Decisão

### Papéis
- **Dono:** administra a instalação (convida, redefine acesso, remove contas) e, no PR 3, guarda as chaves de API. Precisa ativar o 2FA antes de usar qualquer coisa além da própria configuração de 2FA.
- **Membro:** usa a própria conta (preferências, senha, 2FA opcional, exportar, excluir).
- O primeiro dono é criado pela linha de comando do servidor (`panpanzero-admin criar-dono`), que imprime um link de uso único. Nenhuma senha passa pelo terminal.

### Senhas (OWASP Password Storage e Authentication Cheat Sheets)
- **Argon2id** com os padrões do `argon2-cffi` (perfil RFC 9106 de baixa memória: 64 MiB, t=3, p=4), acima do mínimo da OWASP (19 MiB, t=2, p=1). O hash é refeito automaticamente se os parâmetros mudarem.
- No máximo **2 cálculos simultâneos**, para uma rajada de logins não estourar a memória da VM gratuita.
- **De 15 a 128 caracteres**, sem regras de composição. Não pode ser igual ao e-mail.
- Mensagem de erro igual para e-mail inexistente e senha errada; um hash falso é verificado quando a conta não existe, para o tempo de resposta não revelar quem tem conta.
- **5 falhas em 15 minutos** bloqueiam o e-mail (ou o código 2FA da conta) por 15 minutos. O contador fica em memória: com várias réplicas, precisa ir para um armazenamento compartilhado.

### Sessões
- Token aleatório de 256 bits; no banco fica só o **SHA-256**.
- A API recebe o token em `Authorization: Bearer`. Quem guarda o token é o servidor do site (SvelteKit), num cookie **HttpOnly, Secure, SameSite=Lax**. O JavaScript do navegador nunca o vê, e a API não lê cookies, então não há CSRF nela; no site, as ações de formulário do SvelteKit conferem a origem.
- Validade: **7 dias**, ou **24 horas sem uso**. Trocar a senha encerra as outras sessões; redefinir o acesso encerra todas.
- Login com 2FA em duas etapas: a senha certa gera um desafio de **5 minutos** que só serve para enviar o código.

### 2FA (TOTP, RFC 6238)
- `pyotp`, 6 dígitos, 30 segundos; aceita o passo vizinho (relógio do celular adiantado ou atrasado) e **não aceita o mesmo código duas vezes**.
- O segredo fica **cifrado** no banco (Fernet, chave em `PANPAN_CHAVE_SECRETA`). Em produção a API não sobe sem a chave.
- QR code gerado no servidor (`segno`) e entregue como imagem, nunca como HTML.
- **10 códigos de recuperação** de uso único, guardados só como hash e mostrados uma única vez.

### Convites e redefinição
- Link de uso único, preso a um e-mail: **7 dias** para criar conta, **24 horas** para redefinir. Um convite novo anula os pendentes do mesmo e-mail.
- O dono envia o link pelo canal que preferir. Assim o PR 1 não depende de envio de e-mail (Amazon SES entra depois, sem mudar o modelo).
- Redefinir o acesso também desativa o 2FA da pessoa, para cobrir a perda do celular.

### Dados pessoais (LGPD)
- Guardamos só: e-mail, nome, papel, hash da senha, segredo 2FA cifrado, preferências, datas de criação e último acesso, e as sessões ativas.
- **Não guardamos** endereço IP, user-agent, histórico de consultas nem senha em texto.
- **Exportar** (`/conta/exportar`) entrega tudo isso em JSON, sem hashes nem segredos. **Excluir** apaga a conta, as sessões, os códigos e os convites pendentes; pede a senha e, com 2FA ativo, o código. O último dono não pode se excluir.

## Consequências

- Uma instalação nova precisa de acesso ao servidor uma vez, para criar o dono. É o mesmo nível de confiança de quem administra a máquina.
- Se a `PANPAN_CHAVE_SECRETA` se perder, os segredos 2FA ficam ilegíveis: cada pessoa precisa de um link de redefinição. Por isso o guia de operação pede uma cópia da chave fora do servidor.
- O bloqueio por e-mail não impede tentativas espalhadas por muitos e-mails. Numa instalação por convite, com poucas contas, isso é aceitável; um limite por IP no proxy reverso fica para a fase de publicação.

## Referências

- OWASP Password Storage Cheat Sheet e Authentication Cheat Sheet.
- RFC 9106 (Argon2) e RFC 6238 (TOTP).
- Lei 13.709/2018 (LGPD), art. 18 (direitos do titular).

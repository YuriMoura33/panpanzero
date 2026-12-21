# ADR 0014: Backup cifrado do banco

- **Status:** aceito
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33
- **Relacionadas:** [ADR 0013](0013-publicacao-oracle.md)

## Contexto

O banco guarda dados pessoais das contas: e-mails, hashes de senha e segredos de 2FA cifrados, além dos dados coletados. O dono escolheu:
- backups no servidor e no Object Storage da Oracle;
- um comando para baixar cópias para o próprio computador;
- retenção de 7 diários e 4 semanais.

Fatos conferidos na documentação da Oracle em 2026-12-21:
- O Object Storage tem 20 GB no Always Free.
- O ciclo de vida apaga objetos por prefixo e idade, mas o serviço precisa de uma política de permissão para isso.
- Um link pré-autenticado do tipo `AnyObjectWrite` só grava: não lê nem lista, e não pode apagar.
- Esse link exige data de validade, pode ser revogado e a URL é mostrada uma única vez.

## Decisão

1. **`pg_dump -Fc` diário às 03:30 UTC**, por um timer do systemd (`instalar-backup.sh`), antes da janela de reinício das atualizações (04:00).
2. **Cifra com `age` para a chave pública do dono.** O servidor não tem a chave privada, então quem invadir o servidor não consegue abrir backups antigos.
3. **No servidor:** 7 diários e 4 semanais (cópia de domingo) em `/var/backups/panpanzero`, legíveis pelo grupo `ubuntu` para o `scp`.
4. **No Object Storage**, pelo link que só grava, nos prefixos `diario/` e `semanal/`:
   - o ciclo de vida apaga os diários com 8 dias e os semanais com 29;
   - o versionamento impede que um envio com o mesmo nome apague uma cópia;
   - as versões antigas são apagadas com 30 dias.
   Não usei a identidade da VM (instance principal) porque não confirmei como os grupos dinâmicos funcionam nas contas com Identity Domains. Fica para avaliar depois.
5. **Restauração com confirmação** (`restaurar.sh`): para a API, o coletor e o site, e restaura com `pg_restore --clean`.
6. **Testado na CI:** backup, conferência da cifra, perda da tabela, restauração e conferência dos dados, num PostgreSQL de verdade.

## Consequências

- Perder a chave privada `age` torna todos os backups ilegíveis. O dono guarda a chave no gerenciador de senhas.
- O link de envio vence na data de `backup_link_expira_em` (padrão: 31/12/2027). Antes disso, é preciso gerar outro com `tofu apply` e atualizar o `.env`.
- Quem tiver o link pode gravar arquivos no bucket (até 20 GB gratuitos), mas não consegue ler nem apagar backups.
- A cópia no computador do dono é manual (`scp`). Ela protege contra a perda da conta da Oracle.

# Backup do banco

Backup diário cifrado, com cópia no Object Storage da Oracle e no seu computador. Decisões: [ADR 0014](../adr/0014-backup-do-banco.md).

## 1. Gerar o par de chaves (você, uma vez, no seu computador)

```powershell
winget install --id FiloSottile.age -e
age-keygen -o panpanzero-backup.txt
```

- O arquivo `panpanzero-backup.txt` é a **chave privada**. Guarde-o no gerenciador de senhas e apague a cópia solta. Sem ela, nenhum backup pode ser aberto.
- A linha `Public key: age1...` é a chave pública. Só ela vai para o servidor.

## 2. Configurar o servidor

No seu computador, depois do `tofu apply`:

```powershell
cd deploy/oci
tofu output -raw link_backup
```

No servidor, edite o `deploy/.env`:

```ini
PANPAN_BACKUP_DESTINATARIO=age1...
PANPAN_BACKUP_LINK=<o link do comando acima>
```

O link é secreto: ele só grava, mas não deve aparecer em issues nem no chat.

## 3. Agendar e testar

```sh
sudo /opt/panpanzero/deploy/producao/instalar-backup.sh
sudo systemctl start panpanzero-backup.service
journalctl -u panpanzero-backup.service -n 20 --no-pager
```

O log deve terminar com `enviado ao Object Storage`. Confira o arquivo no console da Oracle, no bucket `panpanzero-backups`, na pasta `diario/`.

## 4. Baixar uma cópia para o seu computador

```powershell
scp "ubuntu@<ip_publico>:/var/backups/panpanzero/diario/*.dump.age" .
```

Faça isso de vez em quando, por exemplo uma vez por semana. É o que protege os dados se a conta da Oracle for perdida.

## 5. Restaurar

Isto **apaga os dados atuais**. Copie a chave privada para o servidor só durante a restauração:

```powershell
scp panpanzero-backup.txt ubuntu@<ip_publico>:/tmp/
```

```sh
sudo /opt/panpanzero/deploy/producao/restaurar.sh /var/backups/panpanzero/diario/<arquivo>.dump.age /tmp/panpanzero-backup.txt
shred -u /tmp/panpanzero-backup.txt
/opt/panpanzero/deploy/producao/atualizar.sh sha-xxxxxxx
```

Para restaurar um backup do Object Storage, baixe-o pelo console da Oracle e copie para o servidor com `scp`.

## 6. Manutenção

- **Validade do link de envio:** 31/12/2027 (variável `backup_link_expira_em`). Antes de vencer, mude a data, rode `tofu apply` e atualize o `PANPAN_BACKUP_LINK`.
- **Treine a restauração** de tempos em tempos. Um backup que nunca foi restaurado não está testado de verdade.

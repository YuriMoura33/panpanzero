#!/usr/bin/env bash
# Backup diário do banco, cifrado com age (ADR 0014). Roda pelo timer do systemd
# (instalar-backup.sh) ou à mão: sudo deploy/producao/backup.sh
#
# Guarda 7 diários e 4 semanais em $PANPAN_BACKUP_DIR e envia cada um ao Object Storage
# pelo link que só grava. O servidor só tem a chave pública: quem invadir o servidor
# não consegue abrir backups antigos.
set -euo pipefail

cd "$(dirname "$0")/.."  # deploy/
ler_env() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- || true; }

destinatario="${PANPAN_BACKUP_DESTINATARIO:-$(ler_env PANPAN_BACKUP_DESTINATARIO)}"
link="${PANPAN_BACKUP_LINK:-$(ler_env PANPAN_BACKUP_LINK)}"
pasta="${PANPAN_BACKUP_DIR:-/var/backups/panpanzero}"

case "$destinatario" in
  age1*) ;;
  *) echo "defina PANPAN_BACKUP_DESTINATARIO (chave pública age1...) no deploy/.env" >&2; exit 1 ;;
esac

umask 027
mkdir -p "$pasta/diario" "$pasta/semanal"
nome="panpanzero-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
arquivo="$pasta/diario/$nome"
temporario="$arquivo.parcial"
trap 'rm -f "$temporario"' EXIT  # um dump que falhou no meio não fica para trás

# -Fc: formato do pg_restore, já comprimido.
docker compose -f compose.yaml exec -T db pg_dump -U panpanzero -d panpanzero -Fc \
  | age -r "$destinatario" > "$temporario"
test -s "$temporario" || { echo "backup vazio" >&2; rm -f "$temporario"; exit 1; }
mv "$temporario" "$arquivo"
echo "backup local: $arquivo ($(du -h "$arquivo" | cut -f1))"

if [ "$(date -u +%u)" = 7 ]; then  # domingo
  cp "$arquivo" "$pasta/semanal/$nome"
fi

# Retenção local: 7 diários e 4 semanais (os mais novos).
manter() {
  find "$1" -maxdepth 1 -name '*.dump.age' -printf '%T@ %p\n' | sort -rn \
    | tail -n "+$(($2 + 1))" | cut -d' ' -f2- | xargs -r rm -f
}
manter "$pasta/diario" 7
manter "$pasta/semanal" 4

enviar() {
  curl --fail --silent --show-error --retry 3 --max-time 600 \
    -X PUT --data-binary "@$1" "${link}$2/$(basename "$1")" > /dev/null
}

if [ -z "$link" ]; then
  echo "PANPAN_BACKUP_LINK vazio: backup ficou só no servidor" >&2
  exit 0
fi
enviar "$arquivo" diario
[ -f "$pasta/semanal/$nome" ] && enviar "$pasta/semanal/$nome" semanal
echo "enviado ao Object Storage"

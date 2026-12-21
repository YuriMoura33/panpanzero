#!/usr/bin/env bash
# Instala o age e agenda o backup diário às 03:30 UTC (ADR 0014).
# Uso (uma vez, no servidor): sudo deploy/producao/instalar-backup.sh
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "rode com sudo" >&2; exit 1; }
script="$(cd "$(dirname "$0")" && pwd)/backup.sh"

apt-get install -y age

cat > /etc/systemd/system/panpanzero-backup.service <<UNIT
[Unit]
Description=Backup cifrado do banco do Pan-Pan Zero
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=$script
UNIT

cat > /etc/systemd/system/panpanzero-backup.timer <<'UNIT'
[Unit]
Description=Backup diário do Pan-Pan Zero

[Timer]
OnCalendar=*-*-* 03:30:00 UTC
Persistent=true
RandomizedDelaySec=10m

[Install]
WantedBy=timers.target
UNIT

mkdir -p /var/backups/panpanzero
chown root:ubuntu /var/backups/panpanzero 2>/dev/null || true
# setgid: as subpastas e os arquivos ficam do grupo ubuntu, para você baixar por scp.
chmod 2750 /var/backups/panpanzero
systemctl daemon-reload
systemctl enable --now panpanzero-backup.timer
systemctl list-timers panpanzero-backup.timer --no-pager

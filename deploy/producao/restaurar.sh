#!/usr/bin/env bash
# Restaura um backup no banco do servidor (ADR 0014). APAGA os dados atuais.
# Uso: deploy/producao/restaurar.sh <arquivo.dump.age> <chave-privada-age>
#
# A chave privada fica com o dono (gerenciador de senhas). Copie-a para o servidor só
# durante a restauração e apague em seguida (shred -u).
set -euo pipefail

backup="${1:?informe o arquivo .dump.age}"
chave="${2:?informe o arquivo da chave privada age}"
cd "$(dirname "$0")/.."  # deploy/

if [ "${PANPAN_RESTAURAR_SEM_PERGUNTAR:-}" != "sim" ]; then
  echo "Isto APAGA os dados atuais do banco e põe no lugar os de $(basename "$backup")."
  read -r -p "Para continuar, digite RESTAURAR: " resposta
  [ "$resposta" = "RESTAURAR" ] || { echo "cancelado"; exit 1; }
fi

compose="docker compose -f compose.yaml"
$compose stop api coletor web
age -d -i "$chave" "$backup" \
  | $compose exec -T db pg_restore -U panpanzero -d panpanzero --clean --if-exists --no-owner --exit-on-error
echo "banco restaurado. Suba de novo com deploy/producao/atualizar.sh <versão>."

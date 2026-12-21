#!/bin/sh
# Publica uma versão no servidor (ADR 0013). Quem dispara é o revisor, depois do merge.
# Uso: deploy/producao/atualizar.sh sha-abc1234
set -eu

VERSAO="${1:?informe a versão, por exemplo sha-abc1234 (veja as imagens no GHCR)}"
cd "$(dirname "$0")/.."

test -f .env || { echo "falta deploy/.env (copie de .env.example e preencha)"; exit 1; }
grep -q '^PANPAN_ENVIRONMENT=production' .env || { echo "PANPAN_ENVIRONMENT precisa ser production no deploy/.env"; exit 1; }

# Compose e Caddyfile da mesma versão das imagens (a tag sha-xxxxxxx é o commit).
git -C .. fetch --quiet origin main
git -C .. checkout --quiet --detach "${VERSAO#sha-}"

export VERSAO
compose="docker compose -f compose.yaml -f compose.producao.yaml"
$compose pull
$compose up -d --no-build --remove-orphans
$compose ps
echo "Versão $VERSAO no ar."

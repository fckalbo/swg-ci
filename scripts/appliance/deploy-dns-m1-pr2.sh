#!/usr/bin/env bash
# ForceCommand-safe: M1 PR2 Blocky + sidecar DNS APIs (skip Quay/minio pull).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

./scripts/appliance/ensure-admin-dev-password-env.sh

if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
fi

export FF_DNS_BLOCKING_ENABLED="${FF_DNS_BLOCKING_ENABLED:-true}"
mkdir -p data/blocky
if [[ ! -f data/blocky/amastan-block.txt ]]; then
  printf '%s\n' '# amastan custom denylist — managed by sidecar POST/DELETE /dns/block' \
    >data/blocky/amastan-block.txt
fi

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

echo "==> build sidecar-a..d (dns module)"
"${HA_COMPOSE[@]}" build sidecar-a sidecar-b sidecar-c sidecar-d

echo "==> pull blocky image"
docker pull ghcr.io/0xerr0r/blocky:v0.26

echo "==> up blocky + recreate sidecars (no minio)"
"${HA_COMPOSE[@]}" up -d --no-deps blocky
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d

echo "==> print dns env on sidecar-a"
docker exec swg-project-sidecar-a-1 printenv BLOCKY_API_URL FF_DNS_BLOCKING_ENABLED BLOCKY_BLOCKLIST_PATH || true
docker compose -p swg-project ps blocky || "${HA_COMPOSE[@]}" ps blocky

echo "deploy-dns-m1-pr2: done"

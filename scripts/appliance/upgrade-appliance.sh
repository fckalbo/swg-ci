#!/usr/bin/env bash
# Upgrade appliance images with optional Mongo migration hook.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PROFILE="${SWG_PROFILE:-eval}"
COMPOSE_FILES=(-f docker-compose.yml)
PROFILES=(--profile single)

if [[ "$PROFILE" == "pilot" || "$PROFILE" == "staging" ]]; then
  exec "$ROOT/scripts/archive/eval-staging/deploy-vmware-staging.sh" "${1:-up}"
elif [[ "$PROFILE" == "eval" ]]; then
  COMPOSE_FILES+=(-f compose/archive/docker-compose.eval.yml)
else
  echo "Unknown SWG_PROFILE=$PROFILE (eval|pilot)" >&2
  exit 1
fi

section() { printf '\n==> %s\n' "$1"; }

section "Stopping stack"
docker compose "${COMPOSE_FILES[@]}" "${PROFILES[@]}" down

section "Pulling images"
docker compose "${COMPOSE_FILES[@]}" "${PROFILES[@]}" pull --ignore-pull-failures || true

section "Mongo migrations"
if [[ -f scripts/ops/migrate_mongo.py ]]; then
  python3 scripts/ops/migrate_mongo.py || true
fi

section "Starting stack"
docker compose "${COMPOSE_FILES[@]}" "${PROFILES[@]}" up -d

section "Health check"
if [[ -x scripts/appliance/verify-appliance-health.sh ]]; then
  scripts/appliance/verify-appliance-health.sh --exit-on-fail
fi

echo "upgrade-appliance.sh complete (profile=$PROFILE)"

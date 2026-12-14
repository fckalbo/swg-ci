#!/usr/bin/env bash
# P0 pilot gate: verify stack health, listeners /appeal, observability, demo scripts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

PROJECT="${COMPOSE_PROJECT_NAME:-}"
if [[ -z "$PROJECT" ]]; then
  if docker compose -p swg-project-staging ps --status running sidecar-a 2>/dev/null | grep -q sidecar-a; then
    PROJECT=swg-project-staging
  else
    PROJECT=swg-project
  fi
fi

if [[ "$PROJECT" == "swg-project-staging" ]]; then
  COMPOSE=(
    docker compose -p "$PROJECT"
    -f docker-compose.yml -f compose/archive/docker-compose.ai.yml -f compose/archive/docker-compose.vmware-staging.yml
  )
  if ! command -v nvidia-smi >/dev/null 2>&1 || ! nvidia-smi >/dev/null 2>&1; then
    COMPOSE+=(-f compose/archive/docker-compose.vmware-no-gpu.yml)
  fi
  COMPOSE+=(--profile ha --profile ha-sp)
  STACK_MODE="vmware-staging"
elif docker compose -p "$PROJECT" ps --status running mongo-rs-0 2>/dev/null | grep -q mongo-rs-0; then
  COMPOSE=(
    docker compose -p "$PROJECT"
    -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.lab-appliance.yml
    -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml
    --profile appliance --profile ha --profile ha-redundant --profile email
  )
  STACK_MODE="ha-redundant"
else
  COMPOSE=(docker compose -p "$PROJECT" -f docker-compose.yml --profile ha)
  STACK_MODE="ha"
fi

GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1}"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
WAIT_SECS="${WAIT_SECS:-180}"

section() { printf '\n==> %s\n' "$1"; }

wait_healthy() {
  local deadline=$((SECONDS + WAIT_SECS))
  section "Waiting for core services (max ${WAIT_SECS}s)"
  while (( SECONDS < deadline )); do
    if curl -fsS "${SIDECAR_URL}/health" -o /dev/null 2>/dev/null; then
      echo "Sidecar healthy."
      return 0
    fi
    sleep 5
  done
  echo "ERROR: sidecar not healthy at ${SIDECAR_URL}" >&2
  exit 1
}

wait_mongo_primary() {
  local deadline=$((SECONDS + WAIT_SECS))
  local mongo_user="${MONGODB_ROOT_USER:-swg_admin}"
  local mongo_pass="${MONGODB_ROOT_PASSWORD:-}"
  section "Waiting for Mongo PRIMARY (max ${WAIT_SECS}s)"
  while (( SECONDS < deadline )); do
    local primary=""
    for n in 0 1 2; do
      if [[ -n "$mongo_pass" ]]; then
        # F-133: mongosh password on stdin (never -p on argv).
        primary="$(printf '%s\n' "$mongo_pass" | docker exec -i "swg-project-mongo-rs-${n}-1" mongosh --quiet \
          -u "$mongo_user" --password --authenticationDatabase admin \
          --eval "try{rs.status().members.filter(m=>m.stateStr==='PRIMARY').map(m=>m.name).join(',')}catch(e){''}" 2>/dev/null || true)"
      else
        primary="$(docker exec "swg-project-mongo-rs-${n}-1" mongosh --quiet \
          --eval "try{rs.status().members.filter(m=>m.stateStr==='PRIMARY').map(m=>m.name).join(',')}catch(e){''}" 2>/dev/null || true)"
      fi
      if [[ -n "$primary" ]]; then
        echo "Mongo PRIMARY: $primary"
        return 0
      fi
    done
    sleep 5
  done
  echo "ERROR: Mongo replica set has no PRIMARY after ${WAIT_SECS}s" >&2
  echo "Hint: RESET_HA_DATA=1 make stack-ha-data or prefer make stack-ha for laptop dev" >&2
  exit 1
}

section "Compose validate (${STACK_MODE})"
"${COMPOSE[@]}" config --quiet

wait_healthy

if [[ "$STACK_MODE" == "ha-redundant" ]]; then
  section "Redundant data plane presence"
  "${COMPOSE[@]}" ps redis-master mongo-rs-0 sidecar-a 2>/dev/null | tail -6 || true
  wait_mongo_primary
fi

section "Reload Envoy listeners (HTTPS /appeal)"
bash "$ROOT/scripts/runtime/reload-envoy-listeners.sh"

section "Observability verify"
bash "$ROOT/scripts/ops/verify-observability.sh"

section "Pilot demo (stack already up)"
SKIP_STACK_UP=1 bash "$ROOT/scripts/ops/pilot-demo.sh"

section "P0 gate complete (${STACK_MODE})"
echo "See docsV2/p0-completion-2026-05-28.md for customer-side items (PAC, CA, Slack webhook)."

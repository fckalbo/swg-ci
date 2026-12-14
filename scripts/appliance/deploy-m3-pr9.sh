#!/usr/bin/env bash
# ForceCommand-safe: M3 PR9 OPA/CASB/packs/audit/fleet (sidecar + admin-ui + opa).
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

export FF_OPA_ENABLED="${FF_OPA_ENABLED:-true}"
export FF_CASB_ENABLED="${FF_CASB_ENABLED:-true}"
export FF_POLICY_PACKS_ENABLED="${FF_POLICY_PACKS_ENABLED:-true}"
export FF_AUDIT_BUNDLE_ENABLED="${FF_AUDIT_BUNDLE_ENABLED:-true}"
export FF_FLEET_ENABLED="${FF_FLEET_ENABLED:-false}"

mkdir -p data/audit-bundles config/opa/policies config/policy-packs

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

echo "==> build sidecar-a + admin-ui (M3 PR9)"
"${HA_COMPOSE[@]}" build sidecar-a admin-ui

echo "==> up opa"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate opa

echo "==> recreate sidecars + admin-ui"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-b sidecar-c sidecar-d || true

echo "deploy-m3-pr9: done (OPA=${FF_OPA_ENABLED} CASB=${FF_CASB_ENABLED})"

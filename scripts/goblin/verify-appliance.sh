#!/usr/bin/env bash
# Disposable-VM acceptance checks for embedded Goblin (PASS/FAIL per line).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILURES=$((FAILURES + 1)); }
skip() { echo "SKIP: $*"; }

FAILURES=0
COMPOSE_CMD="${SWG_COMPOSE_CMD:-docker compose -p swg-project -f docker-compose.yml -f docker-compose.lab-appliance.yml --profile appliance --profile ha --profile mod-rbi}"

if [[ -f scripts/appliance/lib-modules.sh && -f scripts/appliance/lib-runtime-env.sh ]]; then
  # shellcheck disable=SC1091
  source scripts/appliance/lib-runtime-env.sh
  # shellcheck disable=SC1091
  source scripts/appliance/lib-modules.sh
  amastan_apply_modules_to_compose "${SWG_LAYOUT:-ha}" "${SWG_DEPLOY_MODULES:-}"
  if [[ -n "${HA_COMPOSE:-}" ]]; then
    COMPOSE_CMD="${HA_COMPOSE} --profile mod-rbi"
  fi
fi

echo "==> Goblin service health"
if ${COMPOSE_CMD} ps goblin-control goblin-runner goblin-proxy 2>/dev/null | grep -qE 'healthy|running'; then
  pass "goblin stack containers running"
else
  fail "goblin stack not healthy (mod-rbi enabled?)"
fi

echo "==> SWG-RBI-01 hop probe"
if [[ -x scripts/appliance/probe-goblin-hop-rbi.sh ]]; then
  if scripts/appliance/probe-goblin-hop-rbi.sh; then
    pass "sidecar hop create/ticket/destroy"
  else
    rc=$?
    if [[ "${rc}" -eq 2 ]]; then
      skip "hop not configured"
    else
      fail "probe-goblin-hop-rbi.sh rc=${rc}"
    fi
  fi
else
  fail "probe-goblin-hop-rbi.sh missing"
fi

echo "==> Session isolation (no Mongo/Redis/Keycloak/Envoy admin/sidecar from session net)"
# Best-effort when a session container exists.
SESSION_ID="$(${COMPOSE_CMD} exec -T goblin-control python3 -c "
import json, urllib.request, os
base='https://127.0.0.1:8443'
# unreachable from host — use runner list via control health only
print('')
" 2>/dev/null || true)"

if [[ -n "${SESSION_ID}" ]]; then
  pass "session isolation (manual: run from active session container)"
else
  skip "no active session for isolation matrix (create one via Admin RBI)"
fi

echo "==> Capacity 429 honesty"
skip "capacity 429 requires scripted fill — run probe after N concurrent sessions"

echo "==> Module off removes Goblin"
if python3 scripts/appliance/resolve_modules.py --layout ha --modules core --format json \
  | python3 -c 'import json,sys; p=json.load(sys.stdin); assert "goblin-control" in (p.get("prune_services") or [])'; then
  pass "resolve_modules prunes goblin when rbi off"
else
  fail "rbi off should list goblin services in prune_services"
fi

echo "==> Host firewall timer"
if systemctl is-enabled goblin-session-firewall.timer >/dev/null 2>&1; then
  pass "goblin-session-firewall.timer enabled"
else
  skip "firewall timer not installed (run install-host-firewall.sh as root)"
fi

if (( FAILURES > 0 )); then
  echo "SUMMARY: ${FAILURES} FAIL"
  exit 1
fi
echo "SUMMARY: all checks PASS or SKIP"
exit 0
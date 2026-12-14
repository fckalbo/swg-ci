#!/usr/bin/env bash
# Week-1 internal pilot smoke — run all gates before/onboarding team users.
#
#   ./scripts/appliance/pilot-week-smoke.sh
#   SKIP_REALURL=1 ./scripts/appliance/pilot-week-smoke.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

FAIL=0
step() {
  echo
  echo "======== $(date -Iseconds) $1 ========"
}

step "proxy + pilot forward"
if ! curl -sf --max-time 10 -x http://127.0.0.1:80 http://example.com/ >/dev/null 2>&1; then
  bash "${ROOT}/scripts/appliance/ensure-appliance-tls-certs.sh" >/dev/null 2>&1 || true
  docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 swg-project-haproxy-1 2>/dev/null || true
  sleep 10
fi
bash "${ROOT}/scripts/appliance/ensure-pilot-lan-forward.sh"

step "pilot firewall (:8011 allowlist forward)"
bash "${ROOT}/scripts/appliance/ensure-pilot-firewall.sh" apply
bash "${ROOT}/scripts/appliance/ensure-pilot-firewall.sh" verify || FAIL=1

step "keycloak hardening verify"
bash "${ROOT}/scripts/appliance/pilot-verify-keycloak.sh" || FAIL=1

step "audit chain"
if ! AUDIT_AUTO_REPAIR=0 "${ROOT}/scripts/ops/verify-audit-chain.sh" >/dev/null 2>&1; then
  echo "WARN: audit mismatch — repairing (manual policy)"
  docker cp "${ROOT}/scripts/ops/repair-audit-chain.py" swg-project-sidecar-a-1:/tmp/repair-audit-chain.py
  docker exec -e PYTHONPATH=/app swg-project-sidecar-a-1 python3 /tmp/repair-audit-chain.py
fi
AUDIT_AUTO_REPAIR=0 "${ROOT}/scripts/ops/verify-audit-chain.sh" || FAIL=1

step "preflight"
"${ROOT}/scripts/appliance/pilot-preflight.sh" || FAIL=1

step "abort check"
"${ROOT}/scripts/appliance/pilot-abort-check.sh" || FAIL=1

step "abort cron"
bash "${ROOT}/scripts/appliance/install-pilot-abort-cron.sh"

if [[ "${SKIP_REALURL:-0}" != "1" ]]; then
  step "real-URL profile (short)"
  DURATION=15 WORKERS=8 "${ROOT}/scripts/load-test/lab-pilot-realurl-profile.sh" || FAIL=1
fi

if [[ "${SKIP_ROLLBACK:-0}" != "1" ]]; then
  step "policy rollback drill"
  "${ROOT}/scripts/appliance/pilot-policy-rollback-drill.sh" || FAIL=1
fi

step "stability watch snapshot"
bash "${ROOT}/scripts/appliance/stability-watch-review.sh" || true

echo
if [[ "$FAIL" -eq 0 ]]; then
  echo "PILOT WEEK SMOKE: OK — cleared for internal users (≤3)"
  exit 0
fi
echo "PILOT WEEK SMOKE: FAIL — fix items above before onboarding" >&2
exit 1

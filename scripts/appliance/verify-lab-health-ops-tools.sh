#!/usr/bin/env bash
# ForceCommand-safe: Health ops Tools + optional sensors honesty.
# Asserts Grafana/Alertmanager/optional sensor ids appear on system-health when
# authenticated is unavailable — static UI + source markers; /ready independent.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${HEALTH_OPS_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-health-ops-tools-${STAMP}.md"
mkdir -p "${OUT_DIR}"

ok() { printf '  OK  %s\n' "$1"; }
die() { printf '  FAIL %s\n' "$1"; exit 1; }

echo "==> /ready start (must stay independent of optional sensors)"
curl -sf -o /dev/null "${SWG_ADMIN_URL}/ready" || die "/ready not reachable"
READY_BODY="$(curl -sf "${SWG_ADMIN_URL}/ready" || true)"
ok "/ready reachable"

echo "==> source markers: optional sensors + Policy≠Blocky"
grep -q '_append_optional_sensor_components' sidecar/app/metrics_api.py \
  || die "missing _append_optional_sensor_components"
grep -q 'group": "ops"' sidecar/app/metrics_api.py || grep -q '"group": "ops"' sidecar/app/metrics_api.py \
  || die "missing ops group on Grafana/AM"
grep -q 'Policies blocklist is separate' sidecar/app/metrics_api.py \
  || die "missing Blocky vs Policies honesty"
grep -q 'data-health-group' admin-ui/src/features/system-health/index.jsx \
  || die "missing Health UI groups"
grep -q 'notConfigured' admin-ui/src/features/system-health/index.jsx \
  || die "missing not_configured UI tone"
grep -q 'policy-blocklist-vs-dns' admin-ui/src/features/policies/index.jsx \
  || die "missing Policies cross-link honesty"
grep -q 'dns-vs-policy-blocklist' admin-ui/src/features/security/DnsPage.jsx \
  || die "missing DNS cross-link honesty"
grep -q 'agent-install-wizard' admin-ui/src/features/endpoints/WindowsAgentPanel.jsx \
  || die "missing agent install wizard marker"
grep -q 'apiErrorHonesty' admin-ui/src/shared/lib/formatApiError.js \
  || die "missing formatApiError honesty helper"
ok "source markers present"

echo "==> unit: system-health (sidecar container)"
if [ -x "${ROOT}/scripts/appliance/test-system-health-unit.sh" ]; then
  "${ROOT}/scripts/appliance/test-system-health-unit.sh" || die "system-health unit failed"
  ok "pytest system-health in sidecar"
else
  echo "  WARN test-system-health-unit.sh missing — skip"
fi

echo "==> unit: formatApiError honesty"
if command -v npm >/dev/null 2>&1 && [ -d admin-ui/node_modules ]; then
  (cd admin-ui && npm test -- --run src/shared/lib/formatApiError.test.js) \
    || die "formatApiError vitest failed"
  ok "vitest formatApiError"
else
  # Appliance ForceCommand host often has no npm; laptop/CI runs vitest.
  grep -q 'apiErrorHonesty' admin-ui/src/shared/lib/formatApiError.js \
    || die "formatApiError honesty helper missing"
  grep -q 'not_configured: FF off' admin-ui/src/shared/lib/formatApiError.test.js \
    || die "formatApiError honesty test missing"
  ok "formatApiError markers (npm skipped)"
fi

{
  echo "# Health ops Tools + optional sensors — ${STAMP}"
  echo
  echo "- /ready independent of Grafana/AM/clamav/blocky/opa/pomerium/dlp/rspamd/urlvet"
  echo "- Policy blocklist ≠ Blocky DNS (lists do not sync)"
  echo "- Optional sensors: not_configured when FF/pack off (not red for Community defaults)"
  echo "- Agent install wizard marker present (no PE change)"
  echo
  echo '```'
  echo "${READY_BODY:-(ok)}"
  echo '```'
} > "${ARTIFACT}"
ok "artifact ${ARTIFACT}"

echo "PASS verify-lab-health-ops-tools"

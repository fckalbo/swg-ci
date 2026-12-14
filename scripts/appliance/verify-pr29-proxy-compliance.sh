#!/usr/bin/env bash
# ForceCommand-safe: PR29 proxy compliance visibility.
# Honesty: signal only — does NOT detect full bypass/VPN/non-enrolled/offline; not bypass prevention.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
# shellcheck source=lib-ff-exit-trap.sh
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_PROXY_COMPLIANCE_VISIBILITY

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='cannot bypass|100% sealed|100% unbypassable|bypass attempts|bypass prevention shipped|Fully secure'
OUT_DIR="${PR29_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr29-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> preamble: Envoy :80 (informational)"
curl -sS -o /dev/null -w "envoy_http=%{http_code}\n" --connect-timeout 2 "http://127.0.0.1:80/" || echo "envoy_http=unreachable"

echo "==> compose default FF_PROXY_COMPLIANCE_VISIBILITY=false"
grep -E 'FF_PROXY_COMPLIANCE_VISIBILITY=\$\{FF_PROXY_COMPLIANCE_VISIBILITY:-false\}' docker-compose.lab-appliance.yml >/dev/null \
  || { echo "FAIL: compose default not false"; exit 1; }

echo "==> banner / copy gates in tree"
grep -q 'Does not detect full bypass' admin-ui/src/features/security/ProxyCompliancePage.jsx \
  || grep -q 'Does not detect full bypass' admin-ui/src/i18n/locales/en-US.json
grep -q 'Suspected unproxied activity' admin-ui/src/i18n/locales/en-US.json
! grep -Eqi 'bypass attempts' admin-ui/src/features/security/ProxyCompliancePage.jsx
grep -q 'ff_trap_capture' scripts/appliance/verify-pr29-proxy-compliance.sh
grep -q 'ff_trap_capture\|lib-ff-exit-trap' scripts/appliance/lib-ff-exit-trap.sh

echo "==> FF off → not_configured (if currently off)"
python3 ./scripts/ops/swg-admin.py show compliance proxy | tee /tmp/pr29-status0.json
grep -Eqi "${BANNED}" /tmp/pr29-status0.json && { echo "FAIL: banned honesty"; exit 1; }
STATUS0="$(python3 -c 'import json; print(json.load(open("/tmp/pr29-status0.json")).get("status"))')"
echo "FACT status0=${STATUS0}"

if [[ "${STATUS0}" != "ok" ]]; then
  echo "==> enable FF for lab verify"
  ./scripts/appliance/apply-pr29-proxy-compliance.sh --enable-ff --skip-admin-ui
  export FF_PROXY_COMPLIANCE_VISIBILITY=true
  python3 ./scripts/ops/swg-admin.py show compliance proxy | tee /tmp/pr29-status1.json
  STATUS1="$(python3 -c 'import json; print(json.load(open("/tmp/pr29-status1.json")).get("status"))')"
  [[ "${STATUS1}" == "ok" ]] || { echo "FAIL: still not ok after enable"; exit 1; }
fi

echo "==> seed DNS-without-proxy (should record)"
python3 ./scripts/ops/swg-admin.py configure compliance proxy seed --confirm \
  --client-ip 10.77.29.10 \
  --qname evil-unproxied.example.lab \
  | tee /tmp/pr29-seed-miss.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr29-seed-miss.json"))
assert d.get("recorded") is True, d
ev=d.get("event") or {}
assert ev.get("reason")=="dns_without_proxy_suspicion", ev
assert ev.get("label")=="suspected_unproxied_event", ev
assert "bypass" not in (ev.get("label") or "").lower()
assert ev.get("attribution") in ("client_ip_only","device_id"), ev
print("OK: suspicion recorded attribution=%s" % ev.get("attribution"))
PY

echo "==> seed with proxy_matched (should NOT record)"
python3 ./scripts/ops/swg-admin.py configure compliance proxy seed --confirm \
  --client-ip 10.77.29.11 \
  --qname matched.example.lab \
  --proxy-matched \
  | tee /tmp/pr29-seed-hit.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr29-seed-hit.json"))
assert d.get("recorded") is False, d
print("OK: proxy_matched → no row")
PY

echo "==> list contains suspicion; honesty banner"
python3 ./scripts/ops/swg-admin.py show compliance proxy | tee /tmp/pr29-status2.json
grep -Eqi "${BANNED}" /tmp/pr29-status2.json && { echo "FAIL: banned in status"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr29-status2.json"))
assert d.get("status")=="ok"
hon=(d.get("honesty") or "").lower()
assert "full bypass" in hon and "vpn" in hon and "non-enrolled" in hon
assert "offline" in hon
assert (d.get("claims") or {}).get("bypass_prevention") is False
events=d.get("suspected_unproxied_events") or []
assert any(e.get("qname")=="evil-unproxied.example.lab" for e in events), events
assert d.get("aggregation") is None
print("OK: list count=%s" % len(events))
PY

{
  echo "# PR29 proxy compliance ${STAMP}"
  echo
  echo "- FF default false; lab enable via apply --enable-ff"
  echo "- seed miss → dns_without_proxy_suspicion; seed match → no row"
  echo "- honesty: signal only; not full bypass/VPN/non-enrolled/offline; not bypass prevention"
  echo "- EXIT trap restores FF_PROXY_COMPLIANCE_VISIBILITY env (compose recreate separate)"
} > "${ARTIFACT}"

echo "PASS verify-pr29-proxy-compliance artifact=${ARTIFACT}"
# EXIT trap restores env capture

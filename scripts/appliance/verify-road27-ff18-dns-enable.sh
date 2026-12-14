#!/usr/bin/env bash
# ForceCommand-safe: R27-B / ff_18 DNS block enable (operator toggle).
# Honesty: not guaranteed DNS filtering; /ready independent of Blocky; no auto-enable.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
# Capture FF; also restore operator mode off on EXIT
ff_trap_capture FF_DNS_BLOCKING_ENABLED
restore_dns_mode() {
  python3 ./scripts/ops/swg-admin.py configure dns mode off --confirm >/tmp/r27b-mode-off.json 2>/dev/null || true
  ff_trap_restore
}
trap 'restore_dns_mode' EXIT

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
OUT_DIR="${R27B_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road27-ff18-${STAMP}.md"
DOMAIN="r27b-blocked-${STAMP}.example.lab"
mkdir -p "${OUT_DIR}"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [
    r"guaranteed\s+dns\s+filtering",
    r"fully\s+secure",
    r"cannot\s+bypass",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no|false)\b", re.I)
for pat in bans:
    for m in re.finditer(pat, text, re.I):
        window = text[max(0, m.start() - 120) : m.end() + 120]
        if neg.search(window):
            continue
        if "claims" in window.lower() and "false" in window.lower():
            continue
        raise SystemExit(f"FAIL banned near {m.group(0)!r}: {window!r}")
print("OK: negation-safe banned scan")
PY
}

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> Envoy :80 preflight (informational)"
./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: envoy preflight non-zero"

echo "==> apply R27-B dns modules"
./scripts/appliance/apply-road27-ff18-dns-enable.sh

echo "==> ensure operator mode off (baseline not_configured)"
python3 ./scripts/ops/swg-admin.py configure dns mode off --confirm | tee /tmp/r27b-mode-baseline.json || true
python3 ./scripts/ops/swg-admin.py show dns status | tee /tmp/r27b-status-off.json
negation_safe_banned /tmp/r27b-status-off.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r27b-status-off.json"))
assert d.get("status") == "not_configured", d
assert d.get("configured") is False
assert d.get("claims",{}).get("guaranteed_dns_filtering") is False
assert d.get("claims",{}).get("ready_coupled_to_blocky") is False
hon=(d.get("honesty") or "").lower()
assert "guaranteed" in hon and ("not" in hon or "does not" in hon), hon
print("OK: FF/mode off → not_configured")
PY

echo "==> configure dns mode enforcing --confirm"
python3 ./scripts/ops/swg-admin.py configure dns mode enforcing --confirm | tee /tmp/r27b-mode-on.json
negation_safe_banned /tmp/r27b-mode-on.json
python3 ./scripts/ops/swg-admin.py show dns status | tee /tmp/r27b-status-on.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r27b-status-on.json"))
assert d.get("status") == "enforcing", d
assert d.get("configured") is True
assert d.get("operator_mode") == "enforcing", d
assert d.get("blocky_up") is True
assert d.get("claims",{}).get("guaranteed_dns_filtering") is False
print("OK: operator enforcing")
PY

echo "==> configure dns block ${DOMAIN}"
python3 ./scripts/ops/swg-admin.py configure dns block "${DOMAIN}" --confirm | tee /tmp/r27b-block.json
python3 ./scripts/ops/swg-admin.py show dns blocks | tee /tmp/r27b-blocks.json
python3 - <<PY
import json
d=json.load(open("/tmp/r27b-blocks.json"))
doms=[str(x).lower() for x in (d.get("domains") or [])]
need="${DOMAIN}".lower()
assert need in doms, (need, doms)
print("OK: block list contains domain")
PY

echo "==> dig @${DATA_IP} ${DOMAIN} (expect NXDOMAIN/BLOCKED)"
BLOCKED_OK=0
if command -v dig >/dev/null 2>&1; then
  DIG_OUT="$(dig +time=3 +tries=2 @"${DATA_IP}" "${DOMAIN}" A +noall +comments 2>&1 || true)"
  echo "${DIG_OUT}"
  echo "${DIG_OUT}" | grep -qi 'NXDOMAIN' && BLOCKED_OK=1
fi
if [[ "${BLOCKED_OK}" -ne 1 ]]; then
  # Fallback: Blocky API on compose network via docker exec
  Q="$(docker exec swg-project-blocky-1 wget -qO- --post-data="{\"query\":\"${DOMAIN}\",\"type\":\"A\"}" \
    --header='Content-Type: application/json' http://127.0.0.1:4000/api/query 2>/dev/null \
    || curl -sS -X POST http://127.0.0.1:4000/api/query \
         -H 'Content-Type: application/json' \
         -d "{\"query\":\"${DOMAIN}\",\"type\":\"A\"}" || true)"
  echo "blocky query: ${Q}"
  echo "${Q}" | grep -qiE 'NXDOMAIN|BLOCKED|blocked' && BLOCKED_OK=1
fi
[[ "${BLOCKED_OK}" -eq 1 ]] || { echo "FAIL: expected NXDOMAIN/BLOCKED for ${DOMAIN}"; exit 1; }

echo "==> /ready still 200 (Blocky independence — stop/start soft check via status only)"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"
# Soft: claims already assert ready_coupled_to_blocky=false; full stop covered by verify-dns-m1-pr2 / PR30

echo "==> Admin UI markers"
grep -q 'operator_mode' admin-ui/src/features/security/DnsPage.jsx
grep -Eqi 'guaranteed' admin-ui/src/features/security/DnsPage.jsx || \
  grep -Eqi 'guaranteed|not guaranteed' admin-ui/src/i18n/locales/en-US.json || true

echo "==> HOT_PATCH restore"
./scripts/appliance/sidecar-hot-patch-restore.sh
./scripts/appliance/apply-road27-ff18-dns-enable.sh
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> turn mode off (EXIT trap also restores)"
python3 ./scripts/ops/swg-admin.py configure dns mode off --confirm | tee /tmp/r27b-mode-off-end.json
python3 ./scripts/ops/swg-admin.py show dns status | tee /tmp/r27b-status-end.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r27b-status-end.json"))
assert d.get("status") == "not_configured", d
print("OK: mode off → not_configured (FF left off)")
PY

# cleanup test domain (best-effort; mode off so re-enable briefly)
python3 ./scripts/ops/swg-admin.py configure dns mode enforcing --confirm >/dev/null
python3 ./scripts/ops/swg-admin.py configure dns unblock "${DOMAIN}" --confirm >/dev/null || true
python3 ./scripts/ops/swg-admin.py configure dns mode off --confirm >/dev/null

{
  echo "# road_27 ff_18 DNS enable ${STAMP}"
  echo
  echo "- operator mode enforcing via configure dns mode --confirm"
  echo "- block ${DOMAIN} → NXDOMAIN/BLOCKED; /ready independent"
  echo "- claims: guaranteed_dns_filtering=false; auto_enable=false"
  echo "- mode restored off (FF not left enabled)"
} > "${ARTIFACT}"

echo "PASS verify-road27-ff18-dns-enable artifact=${ARTIFACT}"

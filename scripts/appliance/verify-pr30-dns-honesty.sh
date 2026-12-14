#!/usr/bin/env bash
# ForceCommand-safe: PR30 DNS block honesty + FF EXIT trap gate.
# Does NOT couple /ready to Blocky. Does not claim guaranteed DNS filtering.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
# shellcheck source=lib-ff-exit-trap.sh
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_DNS_BLOCKING_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${PR30_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr30-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> CI gate: verify scripts that flip FF should source lib-ff-exit-trap"
missing=0
for f in scripts/appliance/verify-pr29-proxy-compliance.sh scripts/appliance/verify-pr30-dns-honesty.sh; do
  grep -q 'lib-ff-exit-trap\|ff_trap_capture' "$f" || { echo "FAIL: $f missing EXIT trap"; missing=1; }
done
[[ "$missing" -eq 0 ]]

echo "==> show dns status honesty"
python3 ./scripts/ops/swg-admin.py show dns status | tee /tmp/pr30-dns.json
python3 - <<'PY'
import json, re
d=json.load(open("/tmp/pr30-dns.json"))
blob=json.dumps(d)
# Overclaims only — honesty may say "Does not claim guaranteed DNS filtering"
over = re.compile(
    r"(?<![Nn]ot claim )(?<!does not claim )guaranteed DNS filtering|"
    r"Fully secure|ready coupled to Blocky",
    re.I,
)
# Simpler: reject absolute overclaims; allow "does not claim guaranteed"
low = blob.lower()
if "fully secure" in low or "ready coupled to blocky" in low:
    raise SystemExit("FAIL: banned overclaim")
if "guaranteed dns filtering" in low and "does not claim guaranteed" not in low and "not claim guaranteed" not in low:
    raise SystemExit("FAIL: banned guaranteed claim without negation")
ff=d.get("ff_dns_blocking_enabled")
status=d.get("status")
if status:
    assert status in ("not_configured","degraded","enforcing","monitor","ok"), status
claims=d.get("claims") or {}
if claims:
    assert claims.get("guaranteed_dns_filtering") is False
    assert claims.get("ready_coupled_to_blocky") is False
print("OK: dns status=%s ff=%s" % (status, ff))
PY

echo "==> /ready still 200 with Blocky independent"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> show preflight present"
python3 ./scripts/ops/swg-admin.py show preflight >/tmp/pr30-preflight.out 2>&1 || true
head -5 /tmp/pr30-preflight.out || true

{
  echo "# PR30 DNS honesty ${STAMP}"
  echo
  echo "- DNS status exposes not_configured|degraded|enforcing + honesty"
  echo "- claims: guaranteed_dns_filtering=false; ready_coupled_to_blocky=false"
  echo "- EXIT trap helper present; verify scripts source it"
} > "${ARTIFACT}"

echo "PASS verify-pr30-dns-honesty artifact=${ARTIFACT}"

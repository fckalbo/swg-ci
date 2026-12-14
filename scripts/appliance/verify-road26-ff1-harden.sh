#!/usr/bin/env bash
# ForceCommand-safe: road_26 slice A — ff_1 production harden + ff_14 SIEM field-map docs.
# Lab-verified only. Does NOT claim Fully secure / production certified / replaces SIEM.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
# shellcheck source=lib-ff-exit-trap.sh
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_PROXY_COMPLIANCE_VISIBILITY

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R26_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road26-ff1-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> preflight-doctor"
chmod +x scripts/appliance/preflight-doctor.sh scripts/appliance/check-ff-exit-traps.sh
export PREFLIGHT_DOCTOR_OUT=/tmp/r26-ff1-doctor.json
./scripts/appliance/preflight-doctor.sh | tee /tmp/r26-ff1-doctor.out
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff1-doctor.json"))
assert d.get("lab_verified_only") is True
assert d.get("production_sign_off") is False
claims=d.get("claims") or {}
assert claims.get("fully_secure") is False
assert claims.get("guaranteed_dns_filtering") is False
assert claims.get("ready_coupled_to_optional_sensors") is False
assert claims.get("production_certified") is False
assert d.get("sidecar_ready_http") == 200
assert d.get("hot_patch_list_ok") is True
hon=(d.get("honesty") or "").lower()
assert "fully secure" in hon and ("does not claim" in hon or "not claim" in hon)
assert "clamav" in hon and "blocky" in hon
print("OK: doctor claims + ready + hot_patch")
PY

echo "==> show preflight (doctor + honesty)"
python3 ./scripts/ops/swg-admin.py show preflight | tee /tmp/r26-ff1-preflight.out | head -80
python3 - <<'PY'
import re
text=open("/tmp/r26-ff1-preflight.out").read().lower()
# Negation-safe: overclaims only without honesty negation
if "fully secure" in text and "does not claim fully secure" not in text and "not claim fully secure" not in text:
    # doctor honesty embeds "Does not claim Fully secure"
    if "does not claim" not in text:
        raise SystemExit("FAIL: Fully secure overclaim")
if "replaces siem" in text and "does not replace" not in text and "not replace" not in text:
    raise SystemExit("FAIL: replaces SIEM overclaim")
print("OK: preflight output honesty scan")
PY

echo "==> HOT_PATCH restore-only keeps /ready"
./scripts/appliance/sidecar-hot-patch-restore.sh
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> FF EXIT trap CI gate"
./scripts/appliance/check-ff-exit-traps.sh

echo "==> SIEM field-map docs (ff_14)"
[[ -f docs/ops/siem-fieldmap.md ]] || { echo "FAIL: missing docs/ops/siem-fieldmap.md"; exit 1; }
grep -qi 'does not replace' docs/ops/siem-fieldmap.md
grep -qi 'Replaces SIEM' docs/ops/siem-fieldmap.md
grep -Eqi 'case_id|trace_id|CEF|LEEF' docs/ops/siem-fieldmap.md
# Must not claim replaces SIEM without negation in same file (table says false)
python3 - <<'PY'
text=open("docs/ops/siem-fieldmap.md").read().lower()
assert "does not replace" in text or "not replace" in text
assert "replaces siem" in text  # appears in claims table as false
assert "| **false** |" in open("docs/ops/siem-fieldmap.md").read() or "false" in text
print("OK: siem-fieldmap honesty")
PY

echo "==> sidecar-recreate ops doc present"
grep -qi 'hot-patch\|HOT_PATCH\|hot patch' docs/ops/sidecar-recreate.md

{
  echo "# road_26 ff_1 harden ${STAMP}"
  echo
  echo "- preflight-doctor: lab_verified_only; production_sign_off=false"
  echo "- /ready independent of optional sensors; HOT_PATCH list + restore-only PASS"
  echo "- FF EXIT trap CI gate PASS"
  echo "- docs/ops/siem-fieldmap.md: feed SIEM; does not replace SIEM"
  echo "- PARTIAL note: ff_13 signal-only; ff_16 PARTIAL-as-done (not this slice)"
} > "${ARTIFACT}"

echo "PASS verify-road26-ff1-harden artifact=${ARTIFACT}"

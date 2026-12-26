#!/usr/bin/env bash
# ForceCommand-safe: R-LC-B / ff_7 auditor buyer-grade polish.
# Ceiling: check value (SHA-256 of the file, not a signature) — not HSM-signed, not WORM, not legal-hold.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_AUDIT_BUNDLE_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${LC_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-lab-ff7-polish-${STAMP}.md"
mkdir -p "${OUT_DIR}"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [r"legally\s+binding", r"\bWORM\b", r"HSM-signed", r"replaces\s+auditor", r"legal-hold"]
neg = re.compile(r"\b(not|does\s+not|is\s+not|never|no|false)\b", re.I)
for pat in bans:
    for m in re.finditer(pat, text, re.I):
        window = text[max(0, m.start()-120):m.end()+120]
        if neg.search(window) or ("claims" in window.lower() and "false" in window.lower()):
            continue
        raise SystemExit(f"FAIL banned near {m.group(0)!r}")
print("OK: negation-safe banned scan")
PY
}

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> hot-patch audit_bundle"
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker cp sidecar/app/m3/audit_bundle.py "${c}:/app/app/m3/audit_bundle.py"
  docker restart "$c" >/dev/null
done
for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:8010/ready && break; sleep 1; done

# Ensure FF on for preview (lab only; Community default stays false in compose)
python3 ./scripts/ops/swg-admin.py show audit-bundle status 2>/dev/null | tee /tmp/lc-b-status.json || true
ff_on="$(python3 -c 'import json;d=json.load(open("/tmp/lc-b-status.json"));print("true" if d.get("ff_audit_bundle_enabled") else "false")' 2>/dev/null || echo false)"
if [[ "$ff_on" != "true" ]]; then
  echo "==> enabling FF_AUDIT_BUNDLE_ENABLED via sidecar-recreate (HOT_PATCH restore)"
  export FF_AUDIT_BUNDLE_ENABLED=true
  ./scripts/appliance/sidecar-recreate.sh
  docker cp sidecar/app/m3/audit_bundle.py swg-project-sidecar-a-1:/app/app/m3/audit_bundle.py || true
  for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
    docker ps --format '{{.Names}}' | grep -qx "$c" || continue
    docker cp sidecar/app/m3/audit_bundle.py "${c}:/app/app/m3/audit_bundle.py"
    docker restart "$c" >/dev/null
  done
  for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:8010/ready && break; sleep 1; done
fi

echo "==> show audit-bundle preview"
python3 ./scripts/ops/swg-admin.py show audit-bundle preview | tee /tmp/lc-b-preview.json
negation_safe_banned /tmp/lc-b-preview.json

python3 - <<'PY'
import json
d=json.load(open("/tmp/lc-b-preview.json"))
p=d.get("preview") or d
assert p.get("assembly") == "v1-lc-b", p.get("assembly")
summary=p.get("summary") or {}
for key in ("policy_diffs_count", "backup_test_result", "visits_table", "case_counts", "honesty_marker"):
    assert key in summary, (key, summary.keys())
marker=(summary.get("honesty_marker") or p.get("banner") or p.get("honesty") or "")
assert "Check value: the SHA-256 of this file" in marker and "not a signature" in marker, marker
assert "not HSM-signed" in marker, marker
assert "not WORM" in marker, marker
assert "not legal-hold" in marker, marker
claims=p.get("claims") or {}
assert claims.get("hsm_signed") is False
assert claims.get("worm") is False
assert claims.get("legal_hold") is False
assert claims.get("replaces_auditor_tool") is False
print("OK: auditor preview five summary sections + check value")
PY

grep -q 'data-testid="audit-bundle-summary"' admin-ui/src/features/audit/AuditBundlePage.jsx
grep -q 'summary-honesty-marker' admin-ui/src/features/audit/AuditBundlePage.jsx
negation_safe_banned sidecar/app/m3/audit_bundle.py
negation_safe_banned admin-ui/src/features/audit/AuditBundlePage.jsx

# Community default stays false
grep -q 'FF_AUDIT_BUNDLE_ENABLED=\${FF_AUDIT_BUNDLE_ENABLED:-false}' docker-compose.lab-appliance.yml

{
  echo "# lab-completable B ff_7 auditor polish ${STAMP}"
  echo
  echo "- assembly=v1-lc-b; five summary sections; check value honesty (not a signature)"
  echo "- Community FF_AUDIT_BUNDLE_ENABLED default remains false"
} > "${ARTIFACT}"

echo "PASS verify-lab-ff7-auditor-polish artifact=${ARTIFACT}"

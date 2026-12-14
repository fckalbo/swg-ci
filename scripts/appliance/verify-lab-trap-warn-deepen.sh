#!/usr/bin/env bash
# ForceCommand-safe: R-LC-C trap-warn deepen (local patterns + hit counts).
# Ceiling: warn on local intel + attacker feeds — not Safe Browsing; not every risky browse.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_PHISH_WARN_ENABLED FF_TRAP_WARN_INTERCEPT

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${LC_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-lab-trap-warn-deepen-${STAMP}.md"
mkdir -p "${OUT_DIR}"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [r"Safe\s+Browsing", r"every\s+risky\s+browse", r"Fully\s+secure", r"block-by-default"]
neg = re.compile(r"\b(not|does\s+not|is\s+not|never|no|false|warn-only)\b", re.I)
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

echo "==> hot-patch phish"
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker exec "$c" mkdir -p /app/app/phish
  docker cp sidecar/app/phish/service.py "${c}:/app/app/phish/service.py"
  docker cp sidecar/app/phish/routes.py "${c}:/app/app/phish/routes.py"
  [[ -f sidecar/app/phish/__init__.py ]] && docker cp sidecar/app/phish/__init__.py "${c}:/app/app/phish/__init__.py"
  docker restart "$c" >/dev/null
done
for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:8010/ready && break; sleep 1; done

# Community default: FF_TRAP_WARN_INTERCEPT stays false
grep -q 'FF_TRAP_WARN_INTERCEPT=\${FF_TRAP_WARN_INTERCEPT:-false}' docker-compose.lab-appliance.yml

echo "==> regression: trap.example + phish.test.lab warn"
python3 ./scripts/ops/swg-admin.py configure phish check https://trap.example/login | tee /tmp/lc-c-trap.json
python3 ./scripts/ops/swg-admin.py configure phish check https://phish.test.lab/x | tee /tmp/lc-c-phish.json
python3 - <<'PY'
import json
for path in ("/tmp/lc-c-trap.json", "/tmp/lc-c-phish.json"):
    d=json.load(open(path))
    assert d.get("verdict") == "warn", d
    assert d.get("mode") == "warn_only", d
    assert d.get("verdict") != "block"
print("OK: demo hosts still warn")
PY

echo "==> new local pattern: credential-harvest.lab"
python3 ./scripts/ops/swg-admin.py configure phish check https://credential-harvest.lab/login | tee /tmp/lc-c-new-host.json
echo "==> new path pattern: /login-phish"
python3 ./scripts/ops/swg-admin.py configure phish check https://example.com/login-phish | tee /tmp/lc-c-new-path.json
python3 - <<'PY'
import json
for path in ("/tmp/lc-c-new-host.json", "/tmp/lc-c-new-path.json"):
    d=json.load(open(path))
    assert d.get("verdict") == "warn", d
    assert d.get("mode") == "warn_only"
print("OK: expanded patterns warn")
PY

echo "==> proceed stays warn-only"
python3 ./scripts/ops/swg-admin.py configure phish check https://trap.example/login --include-html 2>/dev/null | tee /tmp/lc-c-html.json || true
# proceed endpoint via status claims
python3 ./scripts/ops/swg-admin.py show phish | tee /tmp/lc-c-status.json
python3 ./scripts/ops/swg-admin.py show phish patterns | tee /tmp/lc-c-patterns.json
negation_safe_banned /tmp/lc-c-status.json
negation_safe_banned /tmp/lc-c-patterns.json

python3 - <<'PY'
import json
st=json.load(open("/tmp/lc-c-status.json"))
pt=json.load(open("/tmp/lc-c-patterns.json"))
assert st.get("assembly") == "v1-lc-c" or pt.get("assembly") == "v1-lc-c"
patterns = pt.get("patterns") or st.get("patterns") or []
assert len(patterns) >= 5, patterns
hits = pt.get("hit_counts") or st.get("hit_counts") or {}
assert isinstance(hits, dict)
# At least one hit from the checks above
assert any(int(v or 0) > 0 for v in hits.values()), hits
claims = st.get("claims") or pt.get("claims") or {}
assert claims.get("block_by_default") is False
assert claims.get("safe_browsing") is False
assert claims.get("every_risky_browse") is False
hon = (st.get("honesty") or pt.get("honesty") or "").lower()
assert "not safe browsing" in hon or "not google safe browsing" in hon
assert "not every risky browse" in hon
assert st.get("ff_trap_warn_intercept") is False or st.get("ff_trap_warn_intercept") in (False, 0, "false", None)
print("OK: patterns=%s hits=%s" % (len(patterns), hits))
PY

grep -q 'data-testid="phish-patterns"' admin-ui/src/features/security/PhishPage.jsx
negation_safe_banned sidecar/app/phish/service.py
negation_safe_banned admin-ui/src/features/security/PhishPage.jsx

{
  echo "# lab-completable C trap-warn deepen ${STAMP}"
  echo
  echo "- assembly=v1-lc-c; local patterns + hit counts; warn-only"
  echo "- FF_TRAP_WARN_INTERCEPT Community default remains false"
} > "${ARTIFACT}"

echo "PASS verify-lab-trap-warn-deepen artifact=${ARTIFACT}"

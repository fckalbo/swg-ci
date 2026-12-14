#!/usr/bin/env bash
# ForceCommand-safe: R-LC-D runbooks catalog (static YAML Admin + CLI).
# Ceiling: static YAML — not shell; not SOAR; one audit row per run.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_UNUSED_PLACEHOLDER

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${LC_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-lab-runbooks-catalog-${STAMP}.md"
mkdir -p "${OUT_DIR}"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [r"\bSOAR\b", r"playbook\s+engine", r"arbitrary\s+(shell|command)"]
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

[[ -f config/runbooks/lab-honesty-check.yaml ]] || { echo "FAIL: missing lab-honesty-check"; exit 1; }
[[ -f config/runbooks/weekly-dlp-triage.yaml ]] || { echo "FAIL: missing weekly-dlp-triage"; exit 1; }

echo "==> hot-patch runbooks + catalog YAML"
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker exec "$c" mkdir -p /app/app/runbooks /app/config/runbooks
  docker cp sidecar/app/runbooks/service.py "${c}:/app/app/runbooks/service.py"
  docker cp sidecar/app/runbooks/routes.py "${c}:/app/app/runbooks/routes.py"
  docker cp config/runbooks/. "${c}:/app/config/runbooks/"
  docker restart "$c" >/dev/null
done
for i in $(seq 1 60); do curl -sf -o /dev/null http://127.0.0.1:8010/ready && break; sleep 1; done

echo "==> show runbooks catalog"
python3 ./scripts/ops/swg-admin.py show runbooks | tee /tmp/lc-d-cat.json
negation_safe_banned /tmp/lc-d-cat.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/lc-d-cat.json"))
assert d.get("assembly") == "v1-lc-d", d.get("assembly")
names={r.get("name") for r in (d.get("runbooks") or [])}
assert "lab-honesty-check" in names, names
assert "weekly-dlp-triage" in names, names
for rb in d.get("runbooks") or []:
    assert isinstance(rb.get("steps"), list), rb
    # No agent-mutating verbs
    for s in rb["steps"]:
        verb = (s.get("verb") if isinstance(s, dict) else "") or ""
        assert "proxy_mode" not in verb and "pac" not in verb and "enroll" not in verb, verb
claims=d.get("claims") or {}
assert claims.get("arbitrary_shell") is False
assert claims.get("soar") is False
assert claims.get("playbook_engine") is False
hon=(d.get("honesty") or "").lower()
assert "not shell" in hon and "not soar" in hon
print("OK: catalog names=%s" % sorted(names))
PY

echo "==> run weekly-dlp-triage --confirm"
python3 ./scripts/ops/swg-admin.py run weekly-dlp-triage --confirm | tee /tmp/lc-d-run.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/lc-d-run.json"))
assert d.get("ok") is True
run=d.get("run") or {}
assert run.get("runbook")=="weekly-dlp-triage"
assert isinstance(run.get("sub_actions"), list) and len(run["sub_actions"])>=1
print("OK: one audit row for weekly-dlp-triage")
PY

echo "==> existing lab-honesty-check still works"
python3 ./scripts/ops/swg-admin.py run lab-honesty-check --confirm | tee /tmp/lc-d-honesty-run.json
python3 -c 'import json;d=json.load(open("/tmp/lc-d-honesty-run.json"));assert d.get("ok") is True'

grep -q 'data-testid="runbooks-catalog"' admin-ui/src/features/runbooks/RunbooksPage.jsx
grep -q 'path="/runbooks"' admin-ui/src/App.jsx
negation_safe_banned sidecar/app/runbooks/service.py
negation_safe_banned admin-ui/src/features/runbooks/RunbooksPage.jsx
# YAML must not mutate agent
! grep -E 'proxy_mode|pac_path|control_plane_url' config/runbooks/*.yaml

{
  echo "# lab-completable D runbooks catalog ${STAMP}"
  echo
  echo "- assembly=v1-lc-d; Admin /runbooks + weekly-dlp-triage; static YAML only"
} > "${ARTIFACT}"

echo "PASS verify-lab-runbooks-catalog artifact=${ARTIFACT}"

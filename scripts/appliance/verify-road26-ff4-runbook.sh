#!/usr/bin/env bash
# ForceCommand-safe: road_26 slice E — ff_4 slim swg-admin run <runbook>.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_UNUSED_PLACEHOLDER

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R26_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road26-ff4-${STAMP}.md"
mkdir -p "${OUT_DIR}"

[[ -f config/runbooks/lab-honesty-check.yaml ]] || { echo "FAIL: missing runbook yaml"; exit 1; }

echo "==> show runbooks catalog"
python3 ./scripts/ops/swg-admin.py show runbooks | tee /tmp/r26-ff4-cat.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff4-cat.json"))
names={r.get("name") for r in (d.get("runbooks") or [])}
assert "lab-honesty-check" in names, names
claims=d.get("claims") or {}
assert claims.get("arbitrary_shell") is False
assert claims.get("second_cli") is False
print("OK: catalog")
PY

echo "==> run lab-honesty-check"
python3 ./scripts/ops/swg-admin.py run lab-honesty-check --confirm | tee /tmp/r26-ff4-run.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff4-run.json"))
assert d.get("ok") is True
run=d.get("run") or {}
assert run.get("runbook")=="lab-honesty-check"
assert isinstance(run.get("sub_actions"), list) and len(run["sub_actions"])>=1
claims=d.get("claims") or {}
assert claims.get("arbitrary_shell") is False
print("OK: run audit row")
PY

echo "==> unknown runbook clean error"
if python3 ./scripts/ops/swg-admin.py run no-such-runbook --confirm >/tmp/r26-ff4-bad.out 2>&1; then
  echo "FAIL: unknown runbook should error"; exit 1
fi
echo "OK: unknown rejected"

python3 ./scripts/ops/swg-admin.py show runbook-runs | tee /tmp/r26-ff4-runs.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff4-runs.json"))
assert any(r.get("runbook")=="lab-honesty-check" for r in (d.get("runs") or []))
print("OK: runs list")
PY

{
  echo "# road_26 ff_4 runbook ${STAMP}"
  echo "- static YAML lab-honesty-check; one audit row; no shell"
} > "${ARTIFACT}"
echo "PASS verify-road26-ff4-runbook artifact=${ARTIFACT}"

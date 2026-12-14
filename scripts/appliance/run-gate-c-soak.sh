#!/usr/bin/env bash
# Gate C: 4h controlled-origin soak @100 synthetic users (no .env mutation).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

STAMP="gate-c-soak-$(date +%Y%m%d-%H%M%S)"
OUT="${ROOT}/benchmark-results/${STAMP}"
DURATION="${DURATION:-14400}"
USERS="${PILOT_SIM_USERS:-100}"
WARMUP_SEC="${WARMUP_SEC:-120}"

mkdir -p "${ROOT}/benchmark-results/gate-c"
echo "==> Gate C 4h soak @${USERS} users -> $OUT"

# Stop any prior soak
OLD="$(grep -E '^soak_out=' "${ROOT}/benchmark-results/gate-c/soak-path.txt" 2>/dev/null | cut -d= -f2- || true)"
if [[ -n "$OLD" && -f "${OLD}/sim.pid" ]]; then
  OUT_DIR="$OLD" "${ROOT}/scripts/load-test/lab-controlled-origin-test.sh" stop || true
fi

export OUT_DIR="$OUT"
export DURATION="$DURATION"
export PILOT_SIM_USERS="$USERS"
export WARMUP_SEC="$WARMUP_SEC"
export LOAD_TEST_PYTHON="${LOAD_TEST_PYTHON:-${ROOT}/.venv-loadtest/bin/python}"
export SWG_ALLOW_DIRTY_QA=1

"${ROOT}/scripts/load-test/lab-controlled-origin-test.sh" start | tee "${ROOT}/benchmark-results/gate-c/soak-start.log"

chmod +x "${ROOT}/scripts/appliance/gate-c-status.sh"
"${ROOT}/scripts/appliance/gate-c-status.sh" >"${ROOT}/benchmark-results/gate-c/status-refresh.log" 2>&1 || true

echo "OK: soak started — monitor with:"
echo "  OUT_DIR=$OUT ${ROOT}/scripts/load-test/lab-controlled-origin-test.sh status"
echo "  ends ~$(date -u -d "@$(($(date +%s) + DURATION))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo 'in 4h')"

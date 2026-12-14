#!/usr/bin/env bash
# Phase 0 baseline: py-spy, stampede redundancy factor, Sentinel snapshot, SLO seeds.
# Run on lab appliance: ./scripts/load-test/phase0-baseline-capture.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/lib/amastan-secret-env.sh"
OUT="${OUT_DIR:-${ROOT}/benchmark-results/phase0-$(date +%Y%m%d-%H%M%S)}"
STAMP="${STAMP:-$(date +%Y%m%d-%H%M%S)}"
SUDO="${SUDO:-sudo}"
PYSPY="${PYSPY:-${HOME}/.local/bin/py-spy}"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
STAMPEDE_TARGET="${STAMPEDE_TARGET:-http://phase0-stampede-${STAMP}.swg-baseline.test.invalid/path}"
STAMPEDE_USERS="${STAMPEDE_USERS:-100}"
STAMPEDE_DURATION="${STAMPEDE_DURATION:-25}"
PYSPY_SECONDS="${PYSPY_SECONDS:-60}"

mkdir -p "$OUT"
cd "$ROOT"
RP=""
if docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD >/dev/null 2>&1; then
  RP="$(docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
elif [[ -f .env ]]; then
  RP="$(grep -E '^REDIS_PASSWORD=' .env 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"' || true)"
fi

triton_infer_total() {
  docker exec swg-project-triton-1 curl -sf localhost:8002/metrics 2>/dev/null \
    | awk '/^nv_inference_request_success\{/{sum+=$2} END{printf "%.0f", sum+0}'
}

sidecar_ml_path_total() {
  local c="$1"
  docker exec "$c" curl -s localhost:8000/metrics 2>/dev/null \
    | awk '/^swg_classify_path_total\{path="ml_path"\}/{print $2}' | head -1 || echo 0
}

echo "==> Phase 0 baseline → $OUT"
echo "stampede_target=$STAMPEDE_TARGET users=$STAMPEDE_USERS duration=${STAMPEDE_DURATION}s"

echo "==> idle snapshot"
{
  echo "# Phase 0 baseline $STAMP"
  echo "git=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo "uptime=$(uptime)"
  echo "health_ms=$(curl -s -o /dev/null -w '%{time_total}' http://127.0.0.1:8010/health)"
} >"$OUT/summary.md"

echo "==> Sentinel / Redis commandstats"
if [[ -n "$RP" ]]; then
  RP="$RP" amastan_docker_redis_cli swg-project-redis-master-1 INFO commandstats >"$OUT/redis-commandstats.txt" 2>/dev/null || true
fi
for s in 1 2 3; do
  docker exec "swg-project-redis-sentinel-${s}-1" redis-cli -p 26379 INFO all >"$OUT/sentinel-${s}.txt" 2>/dev/null || true
done

TRITON_BEFORE="$(triton_infer_total)"
ML_B="$(sidecar_ml_path_total swg-project-sidecar-b-1)"; ML_B="${ML_B:-0}"
ML_C="$(sidecar_ml_path_total swg-project-sidecar-c-1)"; ML_C="${ML_C:-0}"
ML_D="$(sidecar_ml_path_total swg-project-sidecar-d-1)"; ML_D="${ML_D:-0}"
echo "triton_before=$TRITON_BEFORE ml_b=$ML_B ml_c=$ML_C ml_d=$ML_D" | tee "$OUT/stampede-before.txt"

echo "==> stampede load (sidecar-b/c/d classify pool)"
JWT="$(
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub phase0-stampede --tenant_id global --audience swg-classify --exp_minutes 60 2>/dev/null | tail -1
)"
if [[ -z "$JWT" ]]; then
  echo "ERROR: could not mint classify JWT" >&2
  exit 1
fi
export STAMPEDE_URL="$STAMPEDE_TARGET" JWT STAMPEDE_DURATION STAMPEDE_USERS
docker exec \
  -e STAMPEDE_URL -e JWT -e DURATION="$STAMPEDE_DURATION" -e WORKERS="$STAMPEDE_USERS" \
  swg-project-sidecar-b-1 python3 /swg-repo/scripts/load-test/phase0-stampede-worker.py \
  >"$OUT/stampede-classify.log" 2>&1 &
LOAD_PID=$!

sleep 3
if [[ "${SKIP_PYSPY:-0}" != "1" ]]; then
  echo "==> py-spy sidecar-b (${PYSPY_SECONDS}s, during stampede)"
  PID_B="$(docker inspect -f '{{.State.Pid}}' swg-project-sidecar-b-1)"
  PID_A="$(docker inspect -f '{{.State.Pid}}' swg-project-sidecar-a-1)"
  if [[ -x "$PYSPY" ]]; then
    $SUDO "$PYSPY" record -p "$PID_B" -d "$PYSPY_SECONDS" -o "$OUT/sidecar-b.speedscope.json" --format speedscope \
      2>"$OUT/py-spy-b.log" || echo "WARN: py-spy sidecar-b failed (see $OUT/py-spy-b.log)" >&2
    $SUDO "$PYSPY" record -p "$PID_A" -d 30 -o "$OUT/sidecar-a.speedscope.json" --format speedscope \
      2>"$OUT/py-spy-a.log" || echo "WARN: py-spy sidecar-a failed" >&2
  else
    echo "WARN: py-spy binary missing at $PYSPY" >>"$OUT/summary.md"
  fi
else
  echo "py-spy skipped (SKIP_PYSPY=1)" >>"$OUT/summary.md"
fi

wait "$LOAD_PID" || echo "WARN: stampede load exited non-zero" >&2

TRITON_AFTER="$(triton_infer_total)"
ML_B2="$(sidecar_ml_path_total swg-project-sidecar-b-1)"; ML_B2="${ML_B2:-0}"
ML_C2="$(sidecar_ml_path_total swg-project-sidecar-c-1)"; ML_C2="${ML_C2:-0}"
ML_D2="$(sidecar_ml_path_total swg-project-sidecar-d-1)"; ML_D2="${ML_D2:-0}"
TRITON_DELTA=$((TRITON_AFTER - TRITON_BEFORE))
UNIQUE_KEYS=1
REDUNDANCY="$(awk -v t="$TRITON_DELTA" -v u="$UNIQUE_KEYS" 'BEGIN{printf "%.2f", t/u}')"

{
  echo "triton_after=$TRITON_AFTER triton_delta=$TRITON_DELTA"
  echo "ml_path_delta_b=$((ML_B2 - ML_B)) ml_path_delta_c=$((ML_C2 - ML_C)) ml_path_delta_d=$((ML_D2 - ML_D))"
  echo "unique_classify_keys=$UNIQUE_KEYS"
  echo "redundancy_factor=$REDUNDANCY"
} | tee "$OUT/stampede-after.txt"

LOAD_AVG="$(uptime | awk -F'load average:' '{print $2}' | xargs)"
SYNTH_PCT="$(awk -v l="$LOAD_AVG" 'BEGIN{split(l,a,","); gsub(/ /,"",a[1]); print a[1]}')"

cat >>"$OUT/summary.md" <<EOF

## Stampede (${STAMPEDE_USERS} workers × ${STAMPEDE_DURATION}s, single URL via b/c/d)
- Target: \`$STAMPEDE_TARGET\`
- Classify log: \`stampede-classify.log\`
- Triton infer delta: **$TRITON_DELTA**
- Unique classify keys: **$UNIQUE_KEYS**
- **Redundancy factor: $REDUNDANCY** (target → 1.0 after Phase 3 coalescing)
- ml_path deltas: b=$((ML_B2 - ML_B)) c=$((ML_C2 - ML_C)) d=$((ML_D2 - ML_D))

## Post-stampede
- Load average: $LOAD_AVG
- /health ms: $(curl -s -o /dev/null -w '%{time_total}' http://127.0.0.1:8010/health)

## SLO seeds (absolute)
- /health p99 ≤ 50 ms under classify stampede
- classify p95 ≤ 500 ms at 100 concurrent users (proxy path)
- Sentinel CPU idle < 15% before Phase 3 Redis load

## Sentinel RCA (SMEMBERS hot — from commandstats)
See \`redis-commandstats.txt\` — SMEMBERS usec_per_call and slowlog_count.

## Artifacts
- \`sidecar-a.speedscope.json\`, \`sidecar-b.speedscope.json\` (py-spy)
- \`stampede-classify.log\` (JSON summary)
EOF

echo "==> done — $OUT/summary.md"
cat "$OUT/summary.md"

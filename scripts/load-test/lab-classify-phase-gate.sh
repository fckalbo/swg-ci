#!/usr/bin/env bash
# Audit gate after each classify-optimization phase.
#   PHASE=0 ./scripts/load-test/lab-classify-phase-gate.sh
#   PHASE=1 ./scripts/load-test/lab-classify-phase-gate.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PHASE="${PHASE:-1}"
OUT="${OUT_DIR:-${ROOT}/benchmark-results/phase-${PHASE}-gate-$(date +%Y%m%d-%H%M%S)}"
USER_LEVELS="${USER_LEVELS:-50 100 200}"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
USER_LEVELS="${USER_LEVELS:-50 100}"

mkdir -p "$OUT"

echo "==> Phase ${PHASE} gate — health"
curl -sf http://127.0.0.1:8010/health >/dev/null
curl -sf --max-time 10 -x "$PROXY_URL" http://example.com/ >/dev/null
curl -sf --max-time 15 -x "$PROXY_URL" http://httpbin.org/bytes/1024 >/dev/null

echo "==> Phase ${PHASE} gate — sidecar pinning"
docker inspect swg-project-envoy-a-1 --format '{{range .Mounts}}{{if eq .Destination "/etc/envoy/envoy.yaml"}}{{.Source}}{{end}}{{end}}' | grep -q envoy-a.yaml
docker inspect swg-project-envoy-b-1 --format '{{range .Mounts}}{{if eq .Destination "/etc/envoy/envoy.yaml"}}{{.Source}}{{end}}{{end}}' | grep -q envoy-b.yaml

if [[ "$PHASE" -ge 3 ]]; then
  echo "==> Phase ${PHASE} gate — production classify auth"
  docker exec swg-project-sidecar-a-1 printenv ENVIRONMENT | grep -qiE '^(production|prod)$'
  docker exec swg-project-sidecar-a-1 printenv DEV_MODE | grep -qi '^false$'
  grep -q classify_jwt "$ROOT/config/generated/wasm_plugin_config.json"
  grep -q classify_jwt "$ROOT/config/generated/envoy-a.yaml"
  TOKEN="$(
    python3 "$ROOT/scripts/identity/generate_jwt.py" \
      --sub envoy-wasm --tenant_id global --audience swg-classify --exp_minutes 60 2>/dev/null | tail -1
  )"
  curl -sf --max-time 10 -X POST http://127.0.0.1:8010/classify/fast \
    -H 'Content-Type: application/json' \
    -d "{\"url\":\"http://example.com/\",\"ja3_hash\":\"\",\"method\":\"GET\",\"jwt_token\":\"$TOKEN\"}" \
    | grep -q '"verdict"'
fi

if [[ "$PHASE" -ge 4 ]]; then
  echo "==> Phase ${PHASE} gate — DLP body tap"
  TOKEN="$(
    python3 "$ROOT/scripts/identity/generate_jwt.py" \
      --sub envoy-wasm --tenant_id global --audience swg-classify --exp_minutes 60 2>/dev/null | tail -1
  )"
  CHUNK_B64="$(printf 'hello-world-tap-test' | base64 -w0)"
  curl -sf --max-time 10 -X POST http://127.0.0.1:8010/dlp/tap/chunk \
    -H 'Content-Type: application/json' \
    -d "{\"url\":\"http://httpbin.org/post\",\"method\":\"POST\",\"chunk_b64\":\"$CHUNK_B64\",\"offset\":0,\"eof\":false,\"jwt_token\":\"$TOKEN\"}" \
    | grep -q '"verdict"'
  grep -q upload_verify_kill "$ROOT/config/generated/wasm_plugin_config.json" || \
    grep -q upload_verify_kill "$ROOT/config/generated/envoy-a.yaml"
fi

if [[ "$PHASE" -ge 5 ]]; then
  echo "==> Phase ${PHASE} gate — production readiness"
  "${ROOT}/scripts/load-test/lab-prod-readiness-checklist.sh"

  echo "==> Phase ${PHASE} gate — soak + sidecar-a failover"
  SOAK_SECONDS="${SOAK_SECONDS:-90}" SOAK_WORKERS="${SOAK_WORKERS:-50}" \
    OUT_DIR="$OUT/soak-failover" "${ROOT}/scripts/load-test/lab-soak-failover.sh" | tee "$OUT/soak-failover.log"
fi

if [[ "$PHASE" -ge 6 ]]; then
  echo "==> Phase ${PHASE} gate — HAProxy leastconn + shared sidecar cluster"
  grep -q 'balance leastconn' "$ROOT/config/haproxy.cfg"
  grep -q 'lb_policy: LEAST_REQUEST' "$ROOT/config/generated/envoy-a.yaml"
  grep -q 'address: sidecar-a' "$ROOT/config/generated/envoy-a.yaml"
  grep -q 'address: sidecar-b' "$ROOT/config/generated/envoy-a.yaml"

  echo "==> Phase ${PHASE} gate — upload-only load (target ≥95% @ 200 workers)"
  UPLOAD_OUT="$OUT/upload-only"
  mkdir -p "$UPLOAD_OUT"
  PROXY_URL="$PROXY_URL" USER_LEVELS="$USER_LEVELS" DURATION="${UPLOAD_DURATION:-45}" \
    OUT_DIR="$UPLOAD_OUT" "${ROOT}/scripts/load-test/lab-upload-only-test.sh" | tee "$UPLOAD_OUT/run.log"

  UPLOAD_MIN_PCT="${UPLOAD_MIN_PCT:-95}"
  UPLOAD_AT="${UPLOAD_GATE_WORKERS:-200}"
  ACTUAL="$(
    python3 - "$UPLOAD_OUT/results.json" "$UPLOAD_AT" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
target = int(sys.argv[2])
for level in data.get("levels", []):
    if level.get("workers") == target:
        print(level.get("success_pct", 0))
        break
else:
    print(0)
PY
  )"
  echo "Upload @${UPLOAD_AT}: ${ACTUAL}% (min ${UPLOAD_MIN_PCT}%)"
  if [[ "$PHASE" -ge 7 ]]; then
    echo "NOTE: Phase 7+ uses mixed upload @200 as primary gate (local echo is upload-only stress)"
  else
    python3 - "$ACTUAL" "$UPLOAD_MIN_PCT" <<'PY'
import sys
actual, minimum = float(sys.argv[1]), float(sys.argv[2])
if actual < minimum:
    print(f"FAIL: upload success {actual}% < {minimum}%", file=sys.stderr)
    sys.exit(1)
print(f"OK: upload success {actual}% >= {minimum}%")
PY
  fi
fi

if [[ "$PHASE" -ge 7 ]]; then
  echo "==> Phase ${PHASE} gate — MIME tap skip + local upload endpoint"
  test -f "$ROOT/my-wasm-filter/src/tap_content.rs"
  curl -sf --max-time 10 -X POST http://127.0.0.1:8010/lab/benchmark/upload \
    -H 'Content-Type: application/octet-stream' --data-binary 'phase7-probe' | grep -q '"bytes"'
  curl -sf --max-time 15 -x "$PROXY_URL" -X POST http://sidecar-a:8000/lab/benchmark/upload \
    -H 'Content-Type: application/octet-stream' --data-binary 'phase7-proxy-probe' | grep -q '"bytes"'
fi

echo "==> Phase ${PHASE} gate — mixed load"
PROXY_URL="$PROXY_URL" USER_LEVELS="$USER_LEVELS" DURATION="${DURATION:-45}" \
  OUT_DIR="$OUT" "${ROOT}/scripts/load-test/lab-load-test-mixed.sh"

if [[ "$PHASE" -ge 7 ]]; then
  echo "==> Phase ${PHASE} gate — mixed upload @200 (target ≥${MIXED_UPLOAD_MIN_PCT:-95}%)"
  MIXED_UPLOAD_AT="${MIXED_UPLOAD_GATE_WORKERS:-200}"
  MIXED_UPLOAD_MIN_PCT="${MIXED_UPLOAD_MIN_PCT:-95}"
  MIXED_ACTUAL="$(
    python3 - "$OUT/results.json" "$MIXED_UPLOAD_AT" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
target = int(sys.argv[2])
for level in data.get("levels", []):
    if level.get("total_workers") == target:
        for w in level.get("workloads", []):
            if w.get("workload") == "upload":
                print(w.get("success_pct", 0))
                break
        else:
            print(0)
        break
else:
    print(0)
PY
  )"
  echo "Mixed upload @${MIXED_UPLOAD_AT}: ${MIXED_ACTUAL}% (min ${MIXED_UPLOAD_MIN_PCT}%)"
  python3 - "$MIXED_ACTUAL" "$MIXED_UPLOAD_MIN_PCT" <<'PY'
import sys
actual, minimum = float(sys.argv[1]), float(sys.argv[2])
if actual < minimum:
    print(f"FAIL: mixed upload success {actual}% < {minimum}%", file=sys.stderr)
    sys.exit(1)
print(f"OK: mixed upload success {actual}% >= {minimum}%")
PY
fi

if [[ "$PHASE" -ge 9 ]]; then
  echo "==> Phase ${PHASE} gate — 4 sidecars + Redis DLP tap stream"
  docker ps --format '{{.Names}}' | grep -q sidecar-c-1
  docker ps --format '{{.Names}}' | grep -q sidecar-d-1
  grep -q 'address: sidecar-c' "$ROOT/config/generated/envoy-a.yaml"
  grep -q 'address: sidecar-d' "$ROOT/config/generated/envoy-a.yaml"
  grep -q dlp_tap_redis_stream "$ROOT/config/generated/wasm_plugin_config.json"
  TOKEN="$(
    python3 "$ROOT/scripts/identity/generate_jwt.py" \
      --sub envoy-wasm --tenant_id global --audience swg-classify --exp_minutes 60 2>/dev/null | tail -1
  )"
  CHUNK_B64="$(printf 'phase9-tap-stream' | base64 -w0)"
  curl -sf --max-time 10 -X POST http://127.0.0.1:8010/dlp/tap/enqueue \
    -H 'Content-Type: application/json' \
    -d "{\"url\":\"http://httpbin.org/post\",\"method\":\"POST\",\"chunk_b64\":\"$CHUNK_B64\",\"offset\":0,\"eof\":false,\"jwt_token\":\"$TOKEN\"}" \
    | grep -q '"queued"'

  echo "==> Phase ${PHASE} gate — stress mixed load @1500 and @2000 (realistic)"
  STRESS_OUT="$OUT/stress-realistic"
  mkdir -p "$STRESS_OUT"
  USER_LEVELS="1500 2000" DURATION="${STRESS_DURATION:-60}" OUT_DIR="$STRESS_OUT" \
    "${ROOT}/scripts/load-test/lab-load-test-mixed.sh" | tee "$STRESS_OUT/run.log"

  for TARGET in 1500 2000; do
    MIN="${PHASE9_MIN_PCT:-95}"
    ACTUAL="$(
      python3 - "$STRESS_OUT/results.json" "$TARGET" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
target = int(sys.argv[2])
for level in data.get("levels", []):
    if level.get("total_workers") != target:
        continue
    uploads = [w for w in level.get("workloads", []) if w.get("workload") == "upload"]
    if uploads:
        print(uploads[0].get("success_pct", 0))
    else:
        print(0)
    break
else:
    print(0)
PY
    )"
    echo "Stress upload @${TARGET}: ${ACTUAL}% (min ${MIN}%)"
    python3 - "$ACTUAL" "$MIN" <<'PY'
import sys
actual, minimum = float(sys.argv[1]), float(sys.argv[2])
if actual < minimum:
    print(f"FAIL: stress upload {actual}% < {minimum}%", file=sys.stderr)
    sys.exit(1)
print(f"OK: stress upload {actual}% >= {minimum}%")
PY
  done
fi

echo "==> Phase ${PHASE} gate — container stats"
STATS_CONTAINERS=(
  swg-project-envoy-a-1 swg-project-envoy-b-1
  swg-project-sidecar-a-1 swg-project-sidecar-b-1
)
if [[ "$PHASE" -ge 9 ]]; then
  STATS_CONTAINERS+=(swg-project-sidecar-c-1 swg-project-sidecar-d-1)
fi
docker stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}' \
  "${STATS_CONTAINERS[@]}" | tee "$OUT/container-stats.txt"

echo "OK: phase ${PHASE} gate complete — $OUT"

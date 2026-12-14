#!/usr/bin/env bash
# Audit gate after each classify-optimization phase.
#   PHASE=0 ./scripts/load-test/lab-classify-phase-gate.sh
#   PHASE=1 ./scripts/load-test/lab-classify-phase-gate.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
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
  grep -q classify_jwt "$ROOT/config/dynamic/wasm_plugin_config.json"
  grep -q classify_jwt "$ROOT/config/envoy-a.yaml"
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
  grep -q upload_verify_kill "$ROOT/config/dynamic/wasm_plugin_config.json" || \
    grep -q upload_verify_kill "$ROOT/config/envoy-a.yaml"
fi

if [[ "$PHASE" -ge 5 ]]; then
  echo "==> Phase ${PHASE} gate — production readiness"
  "${ROOT}/scripts/load-test/lab-prod-readiness-checklist.sh"

  echo "==> Phase ${PHASE} gate — soak + sidecar-a failover"
  SOAK_SECONDS="${SOAK_SECONDS:-90}" SOAK_WORKERS="${SOAK_WORKERS:-50}" \
    OUT_DIR="$OUT/soak-failover" "${ROOT}/scripts/load-test/lab-soak-failover.sh" | tee "$OUT/soak-failover.log"
fi

echo "==> Phase ${PHASE} gate — mixed load"
PROXY_URL="$PROXY_URL" USER_LEVELS="$USER_LEVELS" DURATION="${DURATION:-45}" \
  OUT_DIR="$OUT" "${ROOT}/scripts/load-test/lab-load-test-mixed.sh"

echo "==> Phase ${PHASE} gate — container stats"
docker stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}' \
  swg-project-envoy-a-1 swg-project-envoy-b-1 \
  swg-project-sidecar-a-1 swg-project-sidecar-b-1 | tee "$OUT/container-stats.txt"

echo "OK: phase ${PHASE} gate complete — $OUT"

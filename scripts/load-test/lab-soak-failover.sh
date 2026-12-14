#!/usr/bin/env bash
# Phase 5: brief soak + sidecar failover smoke (proxy must stay up).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"
SOAK_SECONDS="${SOAK_SECONDS:-90}"
SOAK_WORKERS="${SOAK_WORKERS:-50}"
OUT="${OUT_DIR:-${ROOT}/benchmark-results/phase-5-soak-$(date +%Y%m%d-%H%M%S)}"

mkdir -p "$OUT"

echo "==> Soak: ${SOAK_WORKERS} workers, ${SOAK_SECONDS}s"
PROXY_URL="$PROXY_URL" USER_LEVELS="$SOAK_WORKERS" DURATION="$SOAK_SECONDS" \
  OUT_DIR="$OUT/soak" "${ROOT}/scripts/load-test/lab-load-test-mixed.sh" | tee "$OUT/soak.log"

echo "==> Failover: restart sidecar-a while proxy probed"
(
  for i in $(seq 1 30); do
    if curl -sf --max-time 5 -x "$PROXY_URL" http://example.com/ >/dev/null 2>&1; then
      echo "probe ok ${i}"
    else
      echo "probe FAIL ${i}" >&2
      exit 1
    fi
    sleep 2
  done
) &
PROBE_PID=$!

sleep 6
echo "==> docker restart sidecar-a"
docker restart swg-project-sidecar-a-1
wait "$PROBE_PID"
echo "OK: proxy survived sidecar-a restart"

echo "==> Waiting for sidecar-a health"
for i in $(seq 1 30); do
  curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null 2>&1 && break
  sleep 2
done
curl -sf http://127.0.0.1:8010/health
echo "OK: soak + failover complete — $OUT"

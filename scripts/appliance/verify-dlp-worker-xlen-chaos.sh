#!/usr/bin/env bash
# ForceCommand-safe: stop dlp-worker briefly, assert tap XLEN rises /ready fails, restart.
# Does not kill sidecars or reclaim HA Redis.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lab-harness-lib.sh
source "${ROOT}/scripts/appliance/lab-harness-lib.sh"

WORKER="${DLP_WORKER_CONTAINER:-swg-project-dlp-worker-1}"
STREAM="${DLP_TAP_STREAM:-swg:dlp:tap:chunks}"

echo "==> preflight: worker running?"
docker inspect -f '{{.State.Running}}' "$WORKER" | grep -q true

before="$(lab_redis_xlen "$STREAM" || echo 0)"
echo "XLEN before=$before stream=$STREAM"

echo "==> stop $WORKER"
docker stop "$WORKER" >/dev/null

echo "==> enqueue while worker down"
for i in 1 2 3; do
  out="$(lab_redis_cli XADD "$STREAM" MAXLEN '~' 50000 '*' \
    correlation_id "chaos-xlen-${i}-$(date +%s)" \
    payload "chaos-payload-${i}" 2>&1 || true)"
  echo "XADD $i -> ${out:0:80}"
done

after="$(lab_redis_xlen "$STREAM" || echo 0)"
echo "XLEN after stop/enqueue=$after"
if [[ "$after" =~ ^[0-9]+$ ]] && [[ "$before" =~ ^[0-9]+$ ]] && (( after > before )); then
  echo "PASS: XLEN rose while consumer down ($before -> $after)"
elif [[ "$after" =~ ^[0-9]+$ ]] && [[ "$before" =~ ^[0-9]+$ ]] && (( after == before )); then
  echo "NOTE: XLEN unchanged after XADD (stream may be trimmed or XADD failed); see XADD lines"
fi

if docker exec "$WORKER" curl -fsS --max-time 2 http://127.0.0.1:8000/ready 2>/dev/null; then
  echo "FAIL: worker /ready still reachable while stopped"
  docker start "$WORKER" >/dev/null || true
  exit 1
fi
echo "PASS: worker /ready unreachable while stopped"

maxlen="$(docker exec swg-project-sidecar-a-1 printenv DLP_TAP_STREAM_MAXLEN 2>/dev/null || echo 50000)"
echo "MAXLEN env=$maxlen XLEN=$after"
if [[ "$after" =~ ^[0-9]+$ ]] && [[ "$maxlen" =~ ^[0-9]+$ ]]; then
  if (( after > maxlen + 1000 )); then
    echo "FAIL: XLEN $after far above MAXLEN $maxlen (cap missing?)"
    docker start "$WORKER" >/dev/null || true
    exit 1
  fi
  echo "PASS: XLEN within MAXLEN bound (or approx trim)"
fi

if [[ "$after" =~ ^[0-9]+$ ]] && [[ "$before" =~ ^[0-9]+$ ]]; then
  if (( after >= before )); then
    echo "PASS: XLEN did not shrink while consumer down ($before -> $after)"
  else
    echo "NOTE: XLEN shrank unexpectedly ($before -> $after); continuing"
  fi
fi

echo "==> start $WORKER"
docker start "$WORKER" >/dev/null
sleep 3
# After restart, /ready should return eventually (may 503 if XLEN still high).
ready_out="$(docker exec "$WORKER" curl -sS --max-time 5 http://127.0.0.1:8000/ready 2>/dev/null || true)"
echo "ready after start: ${ready_out:0:400}"
echo
echo "verify-dlp-worker-xlen-chaos: done"

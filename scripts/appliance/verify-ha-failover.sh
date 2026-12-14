#!/usr/bin/env bash
# HA smoke: stop envoy-a, confirm HAProxy routes to envoy-b (SWG-HA-01).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY="${PROXY:-http://127.0.0.1:80}"
WAIT_SECS="${HA_FAILOVER_WAIT_SECS:-6}"
ENVOY_A="${ENVOY_A_CONTAINER:-swg-project-envoy-a-1}"
ENVOY_B="${ENVOY_B_CONTAINER:-swg-project-envoy-b-1}"

envoy_port80_ok() {
  local name="$1"
  docker exec "$name" awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null
}

section() { printf '==> %s\n' "$1"; }

section "Pre-check both Envoys bind :80"
envoy_port80_ok "$ENVOY_A" || { echo "FAIL: $ENVOY_A not listening on :80" >&2; exit 1; }
envoy_port80_ok "$ENVOY_B" || {
  echo "WARN: $ENVOY_B not listening on :80 — restarting"
  docker restart "$ENVOY_B" >/dev/null
  sleep 8
  envoy_port80_ok "$ENVOY_B" || { echo "FAIL: $ENVOY_B still down on :80" >&2; exit 1; }
}

curl -sf --max-time 8 -x "$PROXY" http://example.com/ >/dev/null || {
  echo "WARN: proxy warming up — retrying..."
  for _ in 1 2 3 4 5; do
    sleep 2
    curl -sf --max-time 8 -x "$PROXY" http://example.com/ >/dev/null && break
  done
}
curl -sf --max-time 8 -x "$PROXY" http://example.com/ >/dev/null || {
  echo "FAIL: proxy unhealthy before failover test" >&2
  exit 1
}

section "Stop $ENVOY_A"
docker stop "$ENVOY_A" >/dev/null

code="000"
for _ in $(seq 1 "$WAIT_SECS"); do
  sleep 1
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -x "$PROXY" http://example.com/ 2>/dev/null || echo 000)"
  [[ "$code" == "200" ]] && break
done

section "Restart $ENVOY_A"
docker start "$ENVOY_A" >/dev/null
sleep 5

if [[ "$code" == "200" ]]; then
  echo "PASS: HA failover proxy=$PROXY http=$code (envoy-b took traffic)"
  exit 0
fi

echo "FAIL: HA failover proxy=$PROXY http=$code (expected 200)" >&2
exit 1

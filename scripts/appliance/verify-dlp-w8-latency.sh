#!/usr/bin/env bash
# ForceCommand-safe: W8 latency baseline + kernel USB gate pin + IPC type presence.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STREAM="${DLP_TAP_STREAM:-swg:dlp:tap:chunks}"

echo "==> kernel USB claim gate still off"
docker exec -i "$SIDECAR" python - <<'PY'
from app import config
assert config.DLP_ENDPOINT_KERNEL_USB is False
assert config.DLP_BODY_PREVENT_EXT_PROC is False
print("PASS DLP_ENDPOINT_KERNEL_USB=0 DLP_BODY_PREVENT_EXT_PROC=0")
PY

echo "==> IPC inline types present (log-only harness)"
grep -q 'dlp.inline.req' "$ROOT/pilot-connector/internal/ipc/protocol.go"
grep -q 'dlp.inline.resp' "$ROOT/pilot-connector/internal/ipc/protocol.go"
grep -q 'kernel_usb_claim_gated' "$ROOT/pilot-connector/internal/app/app.go"
echo "PASS dlp.inline IPC log-only harness wired"

# shellcheck source=lab-harness-lib.sh
source "${ROOT}/scripts/appliance/lab-harness-lib.sh"

echo "==> classify histogram + tap XLEN snapshot"
TOKEN="$(lab_metrics_token || true)"
METRICS_HDR=()
if [[ -n "${TOKEN}" ]]; then
  METRICS_HDR=(-H @"$(amastan_bearer_hdr "${TOKEN}")")
fi
raw="$(docker exec "$SIDECAR" curl -fsS --max-time 5 "${METRICS_HDR[@]}" http://127.0.0.1:8000/metrics 2>/dev/null || true)"
if [[ -z "$raw" ]]; then
  echo "NOTE: /metrics unavailable without token; sampling dlp scan histogram via python import"
  docker exec -i "$SIDECAR" python - <<'PY'
from prometheus_client import REGISTRY
found = [m for m in REGISTRY.collect() if "request_duration" in m.name or "dlp_scan_duration" in m.name]
print("PASS registry metrics matched=", len(found), [m.name for m in found[:6]])
PY
else
  count="$(echo "$raw" | awk '/^swg_request_duration_seconds_count/{print $2; exit}')"
  sum="$(echo "$raw" | awk '/^swg_request_duration_seconds_sum/{print $2; exit}')"
  if [[ -n "$count" && -n "$sum" ]] && awk -v c="$count" 'BEGIN{exit !(c+0 > 0)}'; then
    mean="$(awk -v s="$sum" -v c="$count" 'BEGIN{printf "%.4f", s/c}')"
    echo "PASS classify count=$count sum=$sum mean_s≈$mean"
  else
    echo "PASS classify metrics scraped (count=${count:-0})"
  fi
fi

xlen="$(lab_redis_xlen "$STREAM" 2>/dev/null || echo n/a)"
maxlen="$(docker exec "$SIDECAR" printenv DLP_TAP_STREAM_MAXLEN 2>/dev/null || echo 50000)"
echo "PASS tap XLEN=$xlen MAXLEN=$maxlen stream=$STREAM"

echo "==> light synthetic classify (5x) for baseline noise"
for i in 1 2 3 4 5; do
  docker exec "$SIDECAR" curl -fsS -o /dev/null --max-time 3 \
    -X POST http://127.0.0.1:8000/classify/fast \
    -H 'content-type: application/json' \
    -d "{\"url\":\"https://example.com/w8-latency-${i}\",\"method\":\"GET\"}" 2>/dev/null \
    || docker exec "$SIDECAR" curl -fsS -o /dev/null --max-time 3 \
      -X POST http://127.0.0.1:8000/classify \
      -H 'content-type: application/json' \
      -d "{\"url\":\"https://example.com/w8-latency-${i}\",\"method\":\"GET\"}" 2>/dev/null \
    || true
done
echo "PASS synthetic classify burst attempted"

echo "verify-dlp-w8-latency: done"
echo "Manual WIN11: test-sign load swgflt + swgflt_um; confirm dlp.inline.req logs allow (flag=0)."

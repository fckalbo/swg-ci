#!/usr/bin/env bash
# Synthetic end-to-end gateway probe (FA-058).
# Drives real requests through the data-plane proxy (:80) and publishes results as
# node-exporter textfile metrics so Prometheus can alert even at zero organic traffic.
#
# Metrics emitted (labels: leg):
#   swg_synthetic_gateway_up{probe="allow"}   1 = allow domain returned 2xx/3xx through proxy
#   swg_synthetic_gateway_up{probe="block"}   1 = blocked domain returned 403 through proxy
#   swg_synthetic_gateway_probe_timestamp     unix seconds of last run
#
# Install via cron (every minute):
#   * * * * * /home/swg/swg-project/scripts/appliance/synthetic-gateway-probe.sh >/dev/null 2>&1
set -uo pipefail

PROXY="${SYNTH_PROXY_URL:-http://127.0.0.1:80}"
ALLOW_URL="${SYNTH_ALLOW_URL:-http://example.com/}"
BLOCK_URL="${SYNTH_BLOCK_URL:-http://429men.com/}"
TEXTFILE_DIR="${SYNTH_TEXTFILE_DIR:-/home/swg/swg-project/monitoring/node-exporter-textfile}"
OUT="${TEXTFILE_DIR}/swg_synthetic_gateway.prom"

mkdir -p "$TEXTFILE_DIR"

allow_code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 12 \
  -x "$PROXY" "$ALLOW_URL" 2>/dev/null || echo 000)"
block_code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 12 \
  -x "$PROXY" "$BLOCK_URL" 2>/dev/null || echo 000)"

allow_up=0
case "$allow_code" in 2??|3??) allow_up=1 ;; esac
block_up=0
[ "$block_code" = "403" ] && block_up=1

tmp="$(mktemp "${OUT}.XXXXXX")"
{
  echo '# HELP swg_synthetic_gateway_up Synthetic proxy probe result (1=expected, 0=unexpected).'
  echo '# TYPE swg_synthetic_gateway_up gauge'
  echo "swg_synthetic_gateway_up{probe=\"allow\"} ${allow_up}"
  echo "swg_synthetic_gateway_up{probe=\"block\"} ${block_up}"
  echo '# HELP swg_synthetic_gateway_http_code Last HTTP code observed through the proxy.'
  echo '# TYPE swg_synthetic_gateway_http_code gauge'
  echo "swg_synthetic_gateway_http_code{probe=\"allow\"} ${allow_code}"
  echo "swg_synthetic_gateway_http_code{probe=\"block\"} ${block_code}"
  echo '# HELP swg_synthetic_gateway_probe_timestamp Unix time of last synthetic probe run.'
  echo '# TYPE swg_synthetic_gateway_probe_timestamp gauge'
  echo "swg_synthetic_gateway_probe_timestamp $(date +%s)"
} >"$tmp"
mv -f "$tmp" "$OUT"
chmod 644 "$OUT"

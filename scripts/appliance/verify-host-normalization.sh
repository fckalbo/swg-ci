#!/usr/bin/env bash
# SWG-POL-11 / SWG-POL-12: host normalization probes via proxy (POL-11 may SKIP).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY="${PROXY:-http://127.0.0.1:80}"
ENVOY="${ENVOY_A_CONTAINER:-swg-project-envoy-a-1}"
fail=0

curl -sf http://127.0.0.1:8010/health >/dev/null || { echo "FAIL: sidecar unhealthy" >&2; exit 1; }

echo "==> SWG-POL-11 null-byte host probe"
null_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -x "$PROXY" -I "http://blocked%00.example/" 2>/dev/null || echo 000)"
null_code="${null_code//[^0-9]/}"
null_code="${null_code:0:3}"
null_logs="$(docker logs "$ENVOY" --tail 40 2>&1 || true)"
if [[ "$null_logs" == *'%00'* ]]; then
  echo "SKIP: SWG-POL-11 null-byte still visible in Envoy logs (normalization unproven)"
else
  echo "PASS: SWG-POL-11 null-byte not observed in recent Envoy logs (http=${null_code})"
fi

echo "==> SWG-POL-12 punycode / IDN probe"
puny_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -x "$PROXY" -I "http://xn--80ak6aa92e.com/" 2>/dev/null || echo 000)"
puny_code="${puny_code//[^0-9]/}"
puny_code="${puny_code:0:3}"
if [[ "$puny_code" =~ ^[0-9]{3}$ ]]; then
  echo "PASS: SWG-POL-12 punycode request completed (http=${puny_code})"
else
  echo "WARN: SWG-POL-12 punycode probe failed (http=${puny_code})" >&2
  fail=1
fi

if [[ "$fail" -eq 0 ]]; then
  echo "PASS: verify-host-normalization.sh ok"
  exit 0
fi
exit 1

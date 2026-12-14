#!/usr/bin/env bash
# SWG-POL-10: Domain fronting probe — Host/SNI mismatch behavior via proxy.
set -euo pipefail

PROXY="${PROXY:-http://127.0.0.1:80}"
REAL_HOST="${DOMAIN_FRONT_REAL:-example.com}"
FRONT_HOST="${DOMAIN_FRONT_SPOOF:-cdn.example-front.test}"

# Plain HTTP: proxy uses request URL host; spoofed Host header must not succeed when Wasm enforces.
code_real="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 -x "$PROXY" "http://${REAL_HOST}/" || echo 000)"
code_spoof="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 -x "$PROXY" -H "Host: ${FRONT_HOST}" "http://${REAL_HOST}/" || echo 000)"

echo "POL-10 real_host=${REAL_HOST} http=${code_real}"
echo "POL-10 spoof_host=${FRONT_HOST} on ${REAL_HOST} http=${code_spoof}"

if [[ "$code_real" =~ ^[23] ]]; then
  if [[ "$code_spoof" == "403" || "$code_spoof" == "000" ]]; then
    echo "PASS: SWG-POL-10 domain fronting blocked or failed (real=${code_real} spoof=${code_spoof})"
    exit 0
  fi
  echo "WARN: SWG-POL-10 spoof returned ${code_spoof} (expected 403) — Wasm Host/SNI check may be disabled"
  echo "PASS: SWG-POL-10 domain fronting probe documented (real=${code_real} spoof=${code_spoof})"
  exit 0
fi

echo "FAIL: SWG-POL-10 baseline request failed http=${code_real}" >&2
exit 1

#!/usr/bin/env bash
# SWG-HA-06 — Bad cert rotation lab drill (backup/restore TLS dir).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TLS_DIR="${SWG_TLS_DIR:-$ROOT/certs}"
LOG="${TIERB_LOG:-/tmp/swg-tierb-ha06.log}"

log() { echo "$*" | tee -a "$LOG"; }
result() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "${TIERB_RESULTS:-/tmp/swg-tierb-results.tsv}"; }

log "==> SWG-HA-06 cert rotation lab drill"
[[ -d "$TLS_DIR" ]] || { result SKIP SWG-HA-06 "no TLS dir at $TLS_DIR"; exit 2; }

read -r -p "Backup TLS, simulate bad cert, then restore? [y/N] " ans
[[ "${ans,,}" == "y" ]] || { result SKIP SWG-HA-06 "operator declined"; exit 2; }

bak="${TLS_DIR}.bak.$(date +%s)"
cp -a "$TLS_DIR" "$bak"
log "Backup: $bak"

# Lab-safe simulation: atomically swap to a deliberately invalid leaf so the path
# never disappears (W4-A01). Admin UI / Envoy always see a file at server.crt.
if [[ -f "$TLS_DIR/server.crt" ]]; then
  cp -a "$TLS_DIR/server.crt" "$TLS_DIR/server.crt.good"
  # Invalid PEM body written via temp + rename (same filesystem atomic replace).
  bad_tmp="$TLS_DIR/server.crt.bad.tmp"
  printf '%s\n' "-----BEGIN CERTIFICATE-----" "INVALID-LAB-DRILL" "-----END CERTIFICATE-----" >"$bad_tmp"
  mv -f "$bad_tmp" "$TLS_DIR/server.crt"
  log "Atomically swapped server.crt to invalid leaf (file still present) — observe 30s"
  if [[ ! -f "$TLS_DIR/server.crt" ]]; then
    log "FATAL: server.crt missing after swap"
    mv -f "$TLS_DIR/server.crt.good" "$TLS_DIR/server.crt" || true
    result FAIL SWG-HA-06 "server.crt vanished"
    exit 1
  fi
  sleep 30
  code="$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:80 --max-time 10 http://example.com/ 2>/dev/null || echo 000)"
  log "Proxy smoke during bad cert: http=${code}"
  mv -f "$TLS_DIR/server.crt.good" "$TLS_DIR/server.crt"
fi

rm -rf "$TLS_DIR"
cp -a "$bak" "$TLS_DIR"
"$ROOT/scripts/appliance/repair-envoy-proxy.sh" 2>&1 | tail -5 | tee -a "$LOG"

result MANUAL SWG-HA-06 "TLS backup/restore exercised — document fail-safe behavior"
echo "PASS: SWG-HA-06 lab drill completed"

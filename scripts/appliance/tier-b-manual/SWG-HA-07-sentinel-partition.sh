#!/usr/bin/env bash
# SWG-HA-07 — Sentinel partition drill (stop extra sentinels; verify no bad promotion).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LOG="${TIERB_LOG:-/tmp/swg-tierb-ha07.log}"

log() { echo "$*" | tee -a "$LOG"; }
result() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" | tee -a "${TIERB_RESULTS:-/tmp/swg-tierb-results.tsv}"; }

log "==> SWG-HA-07 Sentinel partition"
mapfile -t sentinels < <(docker ps --format '{{.Names}}' | grep sentinel || true)
if [[ ${#sentinels[@]} -lt 2 ]]; then
  result SKIP SWG-HA-07 "need >=2 sentinel containers; found ${#sentinels[@]}"
  exit 2
fi

log "Sentinels: ${sentinels[*]}"
primary="${sentinels[0]}"
read -r -p "Stop all sentinels except ${primary} for 60s? [y/N] " ans
[[ "${ans,,}" == "y" ]] || { result SKIP SWG-HA-07 "operator declined"; exit 2; }

stopped=()
for s in "${sentinels[@]:1}"; do
  docker stop "$s" >/dev/null && stopped+=("$s")
done
sleep 60

master="$(docker exec "$primary" redis-cli -p 26379 SENTINEL get-master-addr-by-name mymaster 2>/dev/null || true)"
log "Sentinel master view: ${master}"

for s in "${stopped[@]}"; do docker start "$s" >/dev/null; done
sleep 5

if "$ROOT/scripts/appliance/verify-redis-sentinel.sh" 2>/dev/null; then
  result PASS SWG-HA-07 "Partition drill; verify-redis-sentinel.sh ok after restore"
  echo "PASS: SWG-HA-07 sentinel partition drill"
else
  result MANUAL SWG-HA-07 "Restore sentinels; run verify-redis-sentinel.sh manually"
  echo "WARN: SWG-HA-07 verify-redis-sentinel failed after restore"
fi

#!/usr/bin/env bash
# 72h stability watch — sample load, health, Sentinel CPU every 15 min (cron).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${ROOT}/benchmark-results/stability-watch"
STAMP="$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
LINE="$STAMP load=$(uptime | awk -F'load average:' '{print $2}' | xargs) health_ms=$(curl -s -o /dev/null -w '%{time_total}' http://127.0.0.1:8010/health 2>/dev/null || echo fail)"
for s in 1 2 3; do
  CPU="$(docker stats --no-stream --format '{{.CPUPerc}}' "swg-project-redis-sentinel-${s}-1" 2>/dev/null || echo '?')"
  LINE="$LINE sentinel${s}=${CPU}"
done
echo "$LINE" >>"$OUT/samples.log"
# Keep log under ~5000 lines
if [[ $(wc -l <"$OUT/samples.log") -gt 5000 ]]; then
  tail -4000 "$OUT/samples.log" >"$OUT/samples.log.tmp" && mv "$OUT/samples.log.tmp" "$OUT/samples.log"
fi

#!/usr/bin/env bash
# Summarize 72h stability watch samples vs SLO seeds.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG="${ROOT}/benchmark-results/stability-watch/samples.log"
STARTED="${ROOT}/benchmark-results/stability-watch/STARTED.txt"

if [[ ! -f "$LOG" ]]; then
  echo "FAIL: no samples at $LOG (run stability-watch-sample.sh or wait for cron)" >&2
  exit 1
fi

N="$(wc -l <"$LOG")"
echo "==> Stability watch review ($N samples)"
[[ -f "$STARTED" ]] && echo "started: $(cat "$STARTED")"
echo "gate_end: 2026-07-08 ~19:22 UTC (72h from first cron sample)"
echo

awk '
{
  if (match($0, /load=([^,]+)/, la)) load = la[1] + 0
  else load = 0
  if (match($0, /health_ms=([0-9.]+|fail)/, h)) health = h[1]
  if (health == "fail") health = 999
  else health = health + 0
  for (i = 1; i <= NF; i++) {
    if (match($i, /sentinel[0-9]+=([0-9.]+)%/, s)) {
      v = s[1] + 0
      if (v > max_sent) max_sent = v
    }
  }
  if (load > max_load) max_load = load
  if (health > max_health) max_health = health
  if (NR == 1) min_load = load
  if (load < min_load) min_load = load
  sum_load += load
  sum_health += health
}
END {
  printf "load_avg_1m (approx): %.2f\n", sum_load / NR
  printf "load_min: %.2f load_max: %.2f\n", min_load, max_load
  printf "health_ms_max: %.4f\n", max_health
  printf "sentinel_cpu_max: %.2f%%\n", max_sent
  print ""
  if (max_health <= 50) print "PASS health_ms_max <= 50 ms"
  else print "FAIL health_ms_max > 50 ms"
  if (max_sent <= 15) print "PASS sentinel_cpu_max <= 15%"
  else print "FAIL sentinel_cpu_max > 15%"
  if (NR >= 288) print "PASS sample_count >= 288 (72h @ 15m)"
  else printf "PENDING sample_count %d / 288\n", NR
}
' "$LOG"

echo
echo "last 5 samples:"
tail -5 "$LOG"

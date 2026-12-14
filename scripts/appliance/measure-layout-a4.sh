#!/usr/bin/env bash
# A4: sample per-container memory/CPU for ~30 minutes while optional pilot traffic runs.
# Usage: ./scripts/appliance/measure-layout-a4.sh [--minutes 30] [--out DIR]
set -euo pipefail

MINUTES=30
OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --minutes) MINUTES="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUT:-$ROOT/docs/audits/claude-desktop-founder-pack-2026-10-31/a4-measure-${TS}}"
mkdir -p "$OUT"

LAYOUT="$(printenv SWG_LAYOUT || true)"
if [[ -z "$LAYOUT" && -f /etc/amastan/runtime.env ]]; then
  # shellcheck disable=SC1091
  source /etc/amastan/runtime.env
  LAYOUT="${SWG_LAYOUT:-unknown}"
fi
LAYOUT="${LAYOUT:-unknown}"

echo "A4 measure layout=${LAYOUT} minutes=${MINUTES} out=${OUT}"
{
  echo "layout=${LAYOUT}"
  echo "started_utc=${TS}"
  echo "host=$(hostname)"
  free -h
  nproc
  df -h /
} >"${OUT}/host-start.txt"

SAMPLES=$(( MINUTES * 2 ))  # every 30s
echo "container_name,ts_utc,mem_usage,mem_pct,cpu_pct" >"${OUT}/samples.csv"
for i in $(seq 1 "$SAMPLES"); do
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  docker stats --no-stream --format '{{.Name}},'"${ts}"',{{.MemUsage}},{{.MemPerc}},{{.CPUPerc}}' \
    >>"${OUT}/samples.csv" || true
  echo "[${i}/${SAMPLES}] ${ts}"
  sleep 30
done

docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.CPUPerc}}' \
  >"${OUT}/final-stats.txt" || true
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' >"${OUT}/docker-ps.txt" || true
free -h >"${OUT}/host-end.txt"
df -h / >>"${OUT}/host-end.txt"

python3 - <<PY
import csv, collections, json
from pathlib import Path
out = Path(${OUT@Q})
rows = list(csv.DictReader((out / "samples.csv").open()))
by = collections.defaultdict(list)
for r in rows:
    name = r["container_name"]
    mem = r["mem_usage"].split("/")[0].strip()
    by[name].append({"ts": r["ts_utc"], "mem": mem, "mem_pct": r["mem_pct"], "cpu_pct": r["cpu_pct"]})
summary = {k: {"samples": len(v), "last": v[-1] if v else None} for k, v in sorted(by.items())}
(out / "summary.json").write_text(json.dumps({"layout": ${LAYOUT@Q}, "containers": summary}, indent=2))
print(f"wrote {out}/summary.json ({len(summary)} containers)")
PY

echo "A4 measure done → ${OUT}"

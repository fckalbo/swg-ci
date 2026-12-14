#!/usr/bin/env bash
# Sample container CPU/mem and Envoy/sidecar stats during a load-test level.
# Usage: lab-component-profiler.sh <out_dir> <duration_s> [interval_s]
set -euo pipefail

OUT_DIR="${1:?out_dir required}"
DURATION="${2:?duration_s required}"
INTERVAL="${3:-5}"

mkdir -p "$OUT_DIR"

CONTAINERS=(
  swg-project-haproxy-1
  swg-project-envoy-a-1
  swg-project-envoy-b-1
  swg-project-sidecar-a-1
  swg-project-sidecar-b-1
  swg-project-sidecar-c-1
  swg-project-sidecar-d-1
)

snapshot_envoy() {
  local port="$1" name="$2" suffix="$3"
  if curl -sf --max-time 5 "http://127.0.0.1:${port}/stats?format=json" >"${OUT_DIR}/envoy-${name}-stats-${suffix}.json" 2>/dev/null; then
    echo "envoy-${name}-stats-${suffix}" >>"${OUT_DIR}/profiler.log"
  fi
}

snapshot_prometheus() {
  local url="$1" name="$2" suffix="$3"
  if curl -sf --max-time 5 "$url" >"${OUT_DIR}/${name}-metrics-${suffix}.txt" 2>/dev/null; then
    echo "${name}-metrics-${suffix}" >>"${OUT_DIR}/profiler.log"
  fi
}

snapshot_envoy 9901 a start
snapshot_envoy 9902 b start
snapshot_prometheus "http://127.0.0.1:8010/metrics" sidecar-a start

END=$((SECONDS + DURATION + 2))
while (( SECONDS < END )); do
  TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  for c in "${CONTAINERS[@]}"; do
    if docker ps --format '{{.Names}}' | grep -qx "$c"; then
      docker stats --no-stream --format "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}\t{{.BlockIO}}" "$c" 2>/dev/null \
        | awk -v ts="$TS" -F'\t' '{print ts"\t"$0}' >>"${OUT_DIR}/docker-stats.tsv"
    fi
  done
  sleep "$INTERVAL"
done

snapshot_envoy 9901 a end
snapshot_envoy 9902 b end
snapshot_prometheus "http://127.0.0.1:8010/metrics" sidecar-a end

echo "profiler_done duration=${DURATION}s interval=${INTERVAL}s" >>"${OUT_DIR}/profiler.log"

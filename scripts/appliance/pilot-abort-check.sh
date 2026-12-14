#!/usr/bin/env bash
# Abort trigger probe for pilot week (cron every 5–15 min). Exit 1 = abort condition.
#
#   ./scripts/appliance/pilot-abort-check.sh
#   ./scripts/appliance/pilot-abort-check.sh --alert   # print ABORT: lines only
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# shellcheck source=scripts/appliance/pilot-dataplane-probe.sh
source "${ROOT}/scripts/appliance/pilot-dataplane-probe.sh"

LOAD_MAX="${PILOT_ABORT_LOAD:-4.0}"
LOAD_WINDOW_MIN="${PILOT_ABORT_LOAD_MIN:-5}"
HEALTH_MAX_S="${PILOT_ABORT_HEALTH_S:-0.05}"
DISK_MAX_PCT="${PILOT_ABORT_DISK_PCT:-80}"
ALERT_ONLY="${1:-}"

abort() {
  echo "ABORT: $*" >&2
  exit 1
}

warn() {
  echo "WARN: $*" >&2
}

# Load average (1m) — simple threshold; refine with sustained window via log if needed
load_1m="$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0)"
if awk -v l="$load_1m" -v m="$LOAD_MAX" 'BEGIN{exit !(l>m)}'; then
  abort "load_1m=${load_1m} > ${LOAD_MAX} (sustained ${LOAD_WINDOW_MIN}m policy — investigate)"
fi

health_s="$(curl -sf -o /dev/null -w '%{time_total}' --max-time 10 http://127.0.0.1:8010/health 2>/dev/null || echo 999)"
if awk -v t="$health_s" -v m="$HEALTH_MAX_S" 'BEGIN{exit !(t>m)}'; then
  abort "/health ${health_s}s > ${HEALTH_MAX_S}s"
fi

if ! AUDIT_AUTO_REPAIR=0 "${ROOT}/scripts/ops/verify-audit-chain.sh" >/dev/null 2>&1; then
  abort "audit chain verify failed"
fi

disk_pct="$(df -P / 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); print $5}')"
if [[ -n "$disk_pct" ]] && [[ "$disk_pct" -ge "$DISK_MAX_PCT" ]]; then
  abort "disk usage ${disk_pct}% >= ${DISK_MAX_PCT}%"
fi

for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  v="$(docker exec "$c" printenv LAB_BENCHMARK_UPLOAD 2>/dev/null || true)"
  if [[ "$v" == "1" || "$v" == "true" ]]; then
    abort "LAB_BENCHMARK_UPLOAD=1 on $c"
  fi
done

# OOM / restart loops (exit 137)
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1 \
         swg-project-redis-master-1 swg-project-mongo-rs-0-1 swg-project-triton-1; do
  if docker inspect "$c" --format '{{.State.OOMKilled}} {{.RestartCount}}' 2>/dev/null | grep -q 'true'; then
    abort "OOM killed: $c"
  fi
  rc="$(docker inspect "$c" --format '{{.State.ExitCode}}' 2>/dev/null || echo 0)"
  if [[ "$rc" == "137" ]]; then
    abort "container exit 137 (OOM): $c"
  fi
done

LAN_IP="${SWG_LAB_IP:-192.168.122.79}"
for port in 3100 8001 8010; do
  if curl -sf --connect-timeout 2 "http://${LAN_IP}:${port}/ready" >/dev/null 2>&1 \
     || curl -sf --connect-timeout 2 "http://${LAN_IP}:${port}/health" >/dev/null 2>&1; then
    abort "unexpected LAN port open :${port}"
  fi
done

# Stale leader lock
LEADER_KEY="swg:sidecar:background_leader"
rp="$(docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
auth=()
[[ -n "$rp" ]] && auth=(-a "$rp")
holder="$(docker exec swg-project-redis-master-1 redis-cli "${auth[@]}" GET "$LEADER_KEY" 2>/dev/null || true)"
stuck=0
for c in a b c d; do
  if docker logs "swg-project-sidecar-${c}-1" 2>&1 | tail -8 | grep -q "another worker holds the lock"; then
    stuck=$((stuck + 1))
  fi
done
if [[ -n "$holder" && "$stuck" -ge 4 ]]; then
  abort "stale background leader lock holder=$holder ($stuck/4 sidecars stuck)"
fi

# Data-plane: proxy :80 + Envoy health (:80 LISTEN on a/b)
dataplane_fail_streak_abort_if_needed

# Fail-open engagement (metric on sidecar-b)
if docker exec swg-project-sidecar-b-1 curl -sf localhost:8000/metrics 2>/dev/null \
  | awk '/^swg_fail_open_total/{if ($2+0 > 0) found=1} END{exit !found}'; then
  warn "swg_fail_open_total > 0 on sidecar-b (review FAIL-POLICY.md)"
fi

[[ "$ALERT_ONLY" == "--alert" ]] && exit 0
streak="$(grep -E '^DATAPLANE_FAIL_STREAK=' "$PILOT_DATAPLANE_STATE" 2>/dev/null | cut -d= -f2 || echo 0)"
echo "OK: pilot abort check ($(date -Iseconds)) load=${load_1m} health=${health_s}s disk=${disk_pct}% dataplane_streak=${streak} ($(dataplane_probe_report))"
exit 0

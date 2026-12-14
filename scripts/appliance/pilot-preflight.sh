#!/usr/bin/env bash
# Gate A/B preflight — hard pass/fail before pilot users (internal or external).
#
#   ./scripts/appliance/pilot-preflight.sh
#   SWG_PILOT_STRICT_DRIFT=1 ./scripts/appliance/pilot-preflight.sh
#   SWG_ALLOW_DIRTY_QA=1 ./scripts/appliance/pilot-preflight.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
LAN_IP="${SWG_LAB_IP:-192.168.122.79}"
PROXY="${PROXY_URL:-http://127.0.0.1:80}"
HEALTH_MAX_S="${PILOT_HEALTH_MAX_S:-0.05}"
DISK_MAX_PCT="${PILOT_DISK_MAX_PCT:-80}"
STRICT_DRIFT="${SWG_PILOT_STRICT_DRIFT:-0}"

PASS=0
FAIL=0
WARN=0

pass() { echo "PASS: $*"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $*" >&2; FAIL=$((FAIL + 1)); }
warn() { echo "WARN: $*" >&2; WARN=$((WARN + 1)); }

redis_cli() {
  local rp auth=()
  rp="$(docker exec swg-project-redis-master-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  [[ -n "$rp" ]] && auth=(-a "$rp")
  docker exec swg-project-redis-master-1 redis-cli "${auth[@]}" "$@" 2>/dev/null
}

sidecar_env() {
  local c="$1" var="$2"
  docker exec "$c" printenv "$var" 2>/dev/null || true
}

echo "==> Pilot preflight ($(date -Iseconds))"
echo "    repo=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

# --- Audit chain (no auto-repair) ---
if AUDIT_AUTO_REPAIR=0 "${ROOT}/scripts/ops/verify-audit-chain.sh" >/dev/null 2>&1; then
  pass "audit chain verify (AUDIT_AUTO_REPAIR=0)"
else
  fail "audit chain verify"
fi

# --- /health latency ---
health_s="$(curl -sf -o /dev/null -w '%{time_total}' --max-time 10 "${SIDECAR}/health" 2>/dev/null || echo 999)"
if awk -v t="$health_s" -v m="$HEALTH_MAX_S" 'BEGIN{exit !(t<=m)}'; then
  pass "/health ${health_s}s (<= ${HEALTH_MAX_S}s)"
else
  fail "/health ${health_s}s (> ${HEALTH_MAX_S}s)"
fi

# --- sidecar-a NOT in Envoy classify pool ---
pool_bad=0
for ef in envoy-a.yaml envoy-b.yaml; do
  if [[ -f "${ROOT}/config/${ef}" ]] && grep -A40 'name: sidecar_cluster' "${ROOT}/config/${ef}" | grep -q 'address: sidecar-a'; then
    fail "sidecar-a in classify pool ($ef)"
    pool_bad=1
  fi
done
[[ "$pool_bad" -eq 0 ]] && pass "sidecar-a not in envoy classify pool (config)"

# --- Benchmark flags off ---
bench_bad=0
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$c"; then
    v="$(sidecar_env "$c" LAB_BENCHMARK_UPLOAD)"
    if [[ "$v" == "1" || "$v" == "true" || "$v" == "yes" ]]; then
      fail "LAB_BENCHMARK_UPLOAD enabled on $c"
      bench_bad=1
    fi
  fi
done
[[ "$bench_bad" -eq 0 ]] && pass "LAB_BENCHMARK_UPLOAD off (all sidecars)"

# --- Background leader lock ---
LEADER_KEY="swg:sidecar:background_leader"
holder="$(redis_cli GET "$LEADER_KEY" || true)"
if [[ -z "$holder" ]]; then
  warn "background leader lock empty (may elect on next tick)"
else
  alive=0
  for c in a b c d; do
    cn="swg-project-sidecar-${c}-1"
    if docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q "^${cn} Up"; then
      alive=$((alive + 1))
    fi
  done
  stuck=0
  for c in a b c d; do
    if docker logs "swg-project-sidecar-${c}-1" 2>&1 | tail -30 | grep -q "another worker holds the lock"; then
      stuck=$((stuck + 1))
    fi
  done
  if [[ "$stuck" -ge 4 && "$alive" -ge 3 ]]; then
    fail "stale background leader lock (holder=$holder; $stuck sidecars retrying)"
  else
    pass "background leader lock holder=$holder"
  fi
fi

# --- Disk headroom ---
disk_pct="$(df -P / 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); print $5}')"
if [[ -n "$disk_pct" ]] && [[ "$disk_pct" -lt "$DISK_MAX_PCT" ]]; then
  pass "disk usage ${disk_pct}% (< ${DISK_MAX_PCT}%)"
else
  fail "disk usage ${disk_pct:-unknown}% (>= ${DISK_MAX_PCT}%)"
fi

# --- Ghost mongo ---
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q 'mongodb-1'; then
  fail "ghost mongodb-1 container present"
else
  pass "no ghost mongodb-1"
fi

# --- Core containers healthy ---
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1 \
         swg-project-envoy-a-1 swg-project-envoy-b-1 swg-project-haproxy-1 swg-project-triton-1 \
         swg-project-redis-master-1 swg-project-mongo-rs-0-1; do
  if docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q "^${c} Up.*healthy"; then
    : ok
  elif docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q "^${c} Up"; then
    warn "$c up but not healthy"
  else
    fail "$c not running/healthy"
  fi
done
pass "core HA containers running"

# --- LAN exposure (observability + admin) ---
for port in 3100 8001 8010; do
  if curl -sf --connect-timeout 2 "http://${LAN_IP}:${port}/" >/dev/null 2>&1 \
     || curl -sf --connect-timeout 2 "http://${LAN_IP}:${port}/ready" >/dev/null 2>&1 \
     || curl -sf --connect-timeout 2 "http://${LAN_IP}:${port}/health" >/dev/null 2>&1; then
    fail "LAN port ${port} responds (expected refused)"
  else
    pass "LAN :${port} refused"
  fi
done

# --- Proxy path (data plane) ---
# shellcheck source=scripts/appliance/pilot-dataplane-probe.sh
source "${ROOT}/scripts/appliance/pilot-dataplane-probe.sh"
if proxy_http_ok; then
  pass "proxy ${PROXY} -> example.com (HTTP ${PROXY_EXAMPLE_URL})"
else
  fail "proxy ${PROXY} -> example.com ($(dataplane_probe_report))"
fi
for en in swg-project-envoy-a-1 swg-project-envoy-b-1; do
  if envoy_health_ok "$en"; then
    pass "${en} docker health=healthy"
  else
    fail "${en} docker health=$(docker inspect "$en" --format '{{.State.Health.Status}}' 2>/dev/null || echo unknown)"
  fi
  if envoy_port80_listening "$en"; then
    pass "${en} port 80 LISTEN"
  else
    fail "${en} port 80 not bound"
  fi
done

# --- Classify smoke ---
JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub pilot-preflight --tenant_id global --audience swg-classify 2>/dev/null | tail -1 || true)"
if [[ -n "$JWT" ]] && curl -sf --max-time 15 -X POST "${SIDECAR}/classify" \
  -H "Content-Type: application/json" \
  -d "{\"url\":\"http://example.com/\",\"method\":\"GET\",\"jwt_token\":\"${JWT}\"}" >/dev/null; then
  pass "classify smoke (loopback)"
else
  fail "classify smoke"
fi

# --- FAIL_OPEN documented value ---
fo="$(sidecar_env swg-project-sidecar-b-1 FAIL_OPEN)"
if [[ -n "$fo" ]]; then
  pass "FAIL_OPEN=$fo (sidecar-b)"
else
  warn "FAIL_OPEN unset on sidecar-b"
fi

# --- Gunicorn data workers (b/c/d) ---
gw=0
for c in swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1; do
  n="$(docker exec "$c" sh -c "ps aux 2>/dev/null | grep -c '[g]unicorn' || true" 2>/dev/null | tr -d ' ' || echo 0)"
  gw=$((gw + n))
done
if [[ "$gw" -ge 3 ]]; then
  pass "gunicorn data workers=$gw (sidecar-b/c/d)"
else
  warn "gunicorn data workers=$gw (expected >= 3 on b/c/d)"
fi

# --- Deploy drift (optional strict) ---
if [[ "$STRICT_DRIFT" == "1" ]]; then
  if SWG_ALLOW_DIRTY_QA="${SWG_ALLOW_DIRTY_QA:-0}" "${ROOT}/scripts/appliance/verify-qa-manifest-drift.sh" >/dev/null 2>&1; then
    pass "deploy/runtime drift gate"
  else
    fail "deploy/runtime drift gate"
  fi
else
  if [[ -n "$(git status --porcelain --untracked-files=no 2>/dev/null || true)" ]]; then
    warn "git tree has modified tracked files (set SWG_PILOT_STRICT_DRIFT=1 to fail)"
  else
    pass "git tree clean (tracked)"
  fi
fi

# --- Stability watch snapshot ---
if [[ -f "${ROOT}/benchmark-results/stability-watch/samples.log" ]]; then
  n="$(wc -l <"${ROOT}/benchmark-results/stability-watch/samples.log")"
  pass "stability watch samples=$n/288"
else
  warn "no stability watch samples yet"
fi

echo
echo "==> Pilot preflight summary: PASS=$PASS FAIL=$FAIL WARN=$WARN"
if [[ "$FAIL" -gt 0 ]]; then
  echo "PILOT PREFLIGHT: FAIL" >&2
  exit 1
fi
echo "PILOT PREFLIGHT: OK"
exit 0

#!/usr/bin/env bash
# Recreate HA proxy front-end when :80/:443 returns empty reply after reboot/hot-restart.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SOAK_HOLD="${ROOT}/benchmark-results/gate-c/soak-hold"
if [[ -f "$SOAK_HOLD" ]]; then
  hold_ts="$(cat "$SOAK_HOLD" 2>/dev/null || true)"
  hold_epoch="$(date -d "$hold_ts" +%s 2>/dev/null || echo 0)"
  now_epoch="$(date +%s)"
  if [[ "$hold_epoch" -gt 0 && $((now_epoch - hold_epoch)) -lt 86400 ]]; then
    echo "OK: soak hold active ($hold_ts) — skip proxy repair restarts"
    exit 0
  fi
  echo "WARN: stale soak-hold ($hold_ts) — older than 24h; proceeding with repair" >&2
fi

"${ROOT}/scripts/appliance/lab-appliance-disk-guard.sh" 2>/dev/null || true

if [[ -x "${ROOT}/scripts/appliance/repair-redis-aof.sh" ]]; then
  "${ROOT}/scripts/appliance/repair-redis-aof.sh" || true
fi

PROXY="${ENVOY_PROXY_URL:-http://127.0.0.1:80}"
LAN_PROXY="${ENVOY_LAN_PROXY_URL:-http://192.168.122.79:80}"
CERTS="${SWG_CERTS_DIR:-${ROOT}/certs}"

proxy_http_ok() {
  curl -sf --max-time 8 -x "${PROXY}" http://example.com/ >/dev/null 2>&1
}

proxy_https_listener_ok() {
  [[ -f "${CERTS}/ca.crt" && -f "${CERTS}/server.crt" ]] || return 1
  curl -sf --max-time 12 --proxy "${PROXY}" --proxytunnel https://example.com/ >/dev/null 2>&1
}

envoy_port80_bound() {
  local c="$1"
  docker exec "$c" awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null
}

ensure_envoy_listeners() {
  local fixed=0
  for name in swg-project-envoy-a-1 swg-project-envoy-b-1; do
    if docker ps --format '{{.Names}}' | grep -q "^${name}$"; then
      if ! envoy_port80_bound "$name"; then
        echo "WARN: ${name} port 80 not bound — restarting" >&2
        docker restart "$name" >/dev/null 2>&1 || true
        fixed=1
      fi
    fi
  done
  if [[ "$fixed" == "1" ]]; then
    sleep 10
  fi
  for name in swg-project-envoy-a-1 swg-project-envoy-b-1; do
    if docker ps --format '{{.Names}}' | grep -q "^${name}$"; then
      if envoy_port80_bound "$name"; then
        echo "OK: ${name} port 80 bound"
      else
        echo "FAIL: ${name} port 80 still not bound after restart" >&2
        return 1
      fi
    fi
  done
}

if proxy_http_ok && proxy_https_listener_ok; then
  ensure_envoy_listeners || true
  echo "OK: proxy already healthy (${PROXY} + :443 TLS)"
  exit 0
fi

if proxy_http_ok; then
  echo "WARN: HTTP proxy OK but :443 TLS listener check failed — repairing"
else
  echo "==> Proxy unhealthy — ensuring Redis Sentinel (sidecar dependency)"
fi

COMPOSE=(docker compose -p swg-project \
  -f docker-compose.yml \
  -f docker-compose.no-gpu.local.yml \
  -f docker-compose.lab-appliance.yml \
  -f compose/archive/docker-compose.email.yml \
  -f compose/archive/docker-compose.ha-data.yml \
  --profile appliance --profile ha --profile ha-redundant --profile email)

if ! proxy_http_ok; then
  if ! docker ps --format '{{.Names}}' | grep -q 'redis-sentinel-1'; then
    "${COMPOSE[@]}" up -d redis-master redis-replica redis-sentinel-1 redis-sentinel-2 redis-sentinel-3 2>/dev/null || true
    sleep 15
  fi
fi

echo "==> Ensure TLS material before proxy restart"
CA_KEY="${CERTS}/ca.key"
if [[ ! -r "${CA_KEY}" ]]; then
  echo "WARN: ${CA_KEY} unreadable — skip TLS bootstrap (ForceCommand / perms); continue proxy restart" >&2
else
  "${ROOT}/scripts/appliance/ensure-appliance-tls-certs.sh" || {
    echo "WARN: ensure-appliance-tls-certs failed — continue without TLS bootstrap" >&2
  }
fi

echo "==> Sync Wasm policy + classify JWT into Envoy"
if docker ps --format '{{.Names}}' | grep -qx swg-project-sidecar-a-1; then
  "${ROOT}/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" || \
    "${ROOT}/scripts/load-test/lab-sync-envoy-classify-jwt.sh" || true
else
  "${ROOT}/scripts/load-test/lab-sync-envoy-classify-jwt.sh" || true
fi

echo "==> Restarting HAProxy + Envoy A/B"
"${COMPOSE[@]}" restart haproxy envoy-a envoy-b 2>/dev/null || \
  docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml --profile ha \
    restart haproxy envoy-a envoy-b
sleep 12

for i in $(seq 1 20); do
  if proxy_http_ok; then
    echo "OK: proxy ${PROXY} -> example.com (attempt ${i})"
    break
  fi
  sleep 3
done

if ! proxy_http_ok; then
  echo "FAIL: proxy still broken on ${PROXY}" >&2
  exit 1
fi

if curl -sf --max-time 10 -x "${LAN_PROXY}" http://example.com/ >/dev/null; then
  echo "OK: LAN proxy ${LAN_PROXY} -> example.com"
else
  echo "WARN: LAN proxy ${LAN_PROXY} not reachable" >&2
fi

if proxy_https_listener_ok; then
  echo "OK: HTTPS listener :443 (pilot CA trust)"
else
  echo "WARN: :443 TLS listener check failed (see ensure-appliance-tls-certs.sh)" >&2
fi

if docker exec swg-project-haproxy-1 sh -c 'ss -ltn 2>/dev/null | grep -q ":80 "' 2>/dev/null; then
  echo "OK: haproxy port 80 listening"
else
  echo "WARN: could not confirm haproxy port 80" >&2
fi

ensure_envoy_listeners || true

if docker exec swg-project-haproxy-1 sh -c 'ss -ltn 2>/dev/null | grep -q ":443 "' 2>/dev/null; then
  echo "OK: haproxy port 443 listening"
else
  echo "WARN: could not confirm port 443 bind inside haproxy" >&2
fi

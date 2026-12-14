#!/usr/bin/env bash
# Shared helpers for Phase 5C lab harnesses (source from verify-*.sh).
set -euo pipefail

lab_harness_root() {
  if [[ -z "${LAB_HARNESS_ROOT:-}" ]]; then
    LAB_HARNESS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  fi
  printf '%s\n' "$LAB_HARNESS_ROOT"
}

# F-133: REDISCLI_AUTH via --env-file (never redis-cli -a on argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/scripts/lib/amastan-secret-env.sh"

# HAProxy binds data-plane :80 (not host loopback). Prefer SWG_DATA_IP.
lab_default_proxy() {
  local root data_ip
  if [[ -n "${PROXY:-}" ]]; then
    printf '%s\n' "$PROXY"
    return 0
  fi
  root="$(lab_harness_root)"
  data_ip="${SWG_DATA_IP:-}"
  if [[ -z "$data_ip" && -f "${root}/config/dynamic/appliance-lan-ip.env" ]]; then
    # shellcheck disable=SC1090
    source "${root}/config/dynamic/appliance-lan-ip.env" || true
    data_ip="${SWG_DATA_IP:-}"
  fi
  data_ip="${data_ip:-192.168.122.79}"
  printf 'http://%s:80\n' "$data_ip"
}

# Return 0 when HTTP proxy path reaches Envoy (not HAProxy NOSRV / empty reply).
lab_proxy_preflight() {
  local proxy="${1:-$(lab_default_proxy)}"
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -x "$proxy" http://example.com/ 2>/dev/null || true)"
  if [[ "$code" =~ ^[23] ]]; then
    return 0
  fi
  echo "WARN: proxy preflight failed proxy=${proxy} http_code=${code:-000} (HAProxy be_envoy_http NOSRV or Envoy listeners down?)" >&2
  return 1
}

lab_sidecar_compose() {
  local root
  root="$(lab_harness_root)"
  (
    cd "$root"
    docker compose -p swg-project \
      -f docker-compose.yml \
      -f docker-compose.no-gpu.local.yml \
      -f docker-compose.lab-appliance.yml \
      -f compose/archive/docker-compose.email.yml \
      -f compose/archive/docker-compose.ha-data.yml \
      --profile appliance --profile ha --profile ha-redundant --profile email "$@"
  )
}

lab_wait_sidecar_health() {
  local url="${SIDECAR_URL:-http://127.0.0.1:8010}"
  local i
  for i in $(seq 1 45); do
    if curl -sf "${url}/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "FAIL: sidecar not healthy at ${url}" >&2
  return 1
}

lab_redis_cli() {
  local container="${REDIS_CONTAINER:-swg-project-redis-master-1}"
  local sidecar="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
  local pass
  pass="$(docker exec "$sidecar" printenv REDIS_PASSWORD 2>/dev/null || true)"
  REDIS_PASS="${pass}" amastan_docker_redis_cli "$container" "$@"
}

lab_redis_xlen() {
  local stream="${1:-swg:dlp:tap:chunks}"
  lab_redis_cli XLEN "$stream" 2>/dev/null | tail -1 | tr -d '\r'
}

lab_metrics_token() {
  local root token_file
  root="$(lab_harness_root)"
  token_file="${PROMETHEUS_METRICS_TOKEN_FILE:-$root/monitoring/prometheus/secrets/sidecar_metrics_bearer_token}"
  if [[ ! -f "$token_file" && -x "$root/scripts/ops/ensure-prometheus-metrics-token.sh" ]]; then
    "$root/scripts/ops/ensure-prometheus-metrics-token.sh" >/dev/null 2>&1 || true
  fi
  if [[ -f "$token_file" ]]; then
    tr -d '\n' < "$token_file"
  fi
}

lab_env_backup() {
  local root envf
  root="$(lab_harness_root)"
  envf="${root}/.env"
  LAB_ENV_BACKUP="$(mktemp)"
  if [[ -f "$envf" ]]; then
    cp "$envf" "$LAB_ENV_BACKUP"
  else
    : > "$LAB_ENV_BACKUP"
  fi
  export LAB_ENV_BACKUP
}

lab_env_restore() {
  local root envf
  root="$(lab_harness_root)"
  envf="${root}/.env"
  if [[ -n "${LAB_ENV_BACKUP:-}" && -f "$LAB_ENV_BACKUP" ]]; then
    cp "$LAB_ENV_BACKUP" "$envf"
    rm -f "$LAB_ENV_BACKUP"
  fi
}

lab_env_upsert() {
  local key="$1" val="$2"
  local root envf
  root="$(lab_harness_root)"
  envf="${root}/.env"
  touch "$envf"
  if grep -q "^${key}=" "$envf" 2>/dev/null; then
    sed -i "s|^${key}=.*|${key}=${val}|" "$envf"
  else
    printf '%s=%s\n' "$key" "$val" >> "$envf"
  fi
}

lab_recreate_sidecar_a() {
  echo "==> Recreating sidecar-a (apply .env)"
  lab_sidecar_compose up -d --force-recreate --no-deps sidecar-a
  lab_wait_sidecar_health
}

lab_sidecar_env_begin() {
  local classify_rps="${1:-}"
  local admin_per_min="${2:-}"
  lab_env_backup
  if [[ -n "$classify_rps" ]]; then
    lab_env_upsert CLASSIFY_RATE_LIMIT_RPS "$classify_rps"
  fi
  if [[ -n "$admin_per_min" ]]; then
    lab_env_upsert ADMIN_WRITE_RATE_LIMIT_PER_MIN "$admin_per_min"
  fi
  lab_recreate_sidecar_a
  sleep 3
}

lab_sidecar_env_end() {
  lab_env_restore
  lab_recreate_sidecar_a >/dev/null 2>&1 || true
}

lab_read_wasm_one_in_n() {
  local root cfg
  root="$(lab_harness_root)"
  cfg="${root}/config/generated/wasm_plugin_config.json"
  python3 -c "import json; d=json.load(open('$cfg')); print(max(1, int(d.get('upload_tap_one_in_n', 10))))"
}

lab_wasm_upload_body_tap_total() {
  local stats_a stats_b a b
  stats_a="${ENVOY_STATS_URL:-http://127.0.0.1:9901/stats/prometheus}"
  stats_b="${ENVOY_B_STATS_URL:-http://127.0.0.1:9902/stats/prometheus}"
  a="$(curl -s "$stats_a" 2>/dev/null | awk '/^swg_wasm_upload_body_tap_total/ {print $2; exit}' || true)"
  b="$(curl -s "$stats_b" 2>/dev/null | awk '/^swg_wasm_upload_body_tap_total/ {print $2; exit}' || true)"
  echo $(( ${a:-0} + ${b:-0} ))
}

# Bust Wasm L2 verdict cache and trigger upload fast-path/tap (unique :authority per call).
lab_curl_proxy_post_json() {
  local url="${1:-http://example.com/}"
  local body_file="$2"
  local tag="${3:-tap}"
  local proxy="${4:-$(lab_default_proxy)}"
  local host="swg-${tag}-$(date +%s%N)-${RANDOM}.tap.test"
  local resolve_ip="${DLP_TAP_RESOLVE_IP:-93.184.216.34}"
  curl -s -o /dev/null --max-time 60 \
    --resolve "${host}:80:${resolve_ip}" \
    -x "$proxy" -X POST \
    -H "Content-Type: application/json" \
    -d @"${body_file}" \
    "http://${host}/" || true
}

lab_sidecar_compose_load_test() {
  local root
  root="$(lab_harness_root)"
  (
    cd "$root"
    docker compose -p swg-project \
      -f docker-compose.yml \
      -f docker-compose.no-gpu.local.yml \
      -f docker-compose.lab-appliance.yml \
      -f docker-compose.stabilization.yml \
      -f compose/archive/docker-compose.email.yml \
      -f compose/archive/docker-compose.ha-data.yml \
      -f compose/lab-controlled-origin.yml \
      --profile appliance --profile ha --profile ha-redundant --profile email --profile load-test "$@"
  )
}

lab_start_controlled_origin() {
  echo "==> Starting lab-origin (controlled local nginx)"
  lab_sidecar_compose_load_test up -d lab-origin
  sleep 3
  if ! docker exec swg-project-lab-origin-1 wget -qO- http://127.0.0.1/health >/dev/null 2>&1; then
    echo "WARN: lab-origin health check failed" >&2
  fi
}

lab_verify_controlled_origin_dns() {
  local host="${1:-unknown-001.controlled.lab}"
  echo "==> DNS from envoy-a for ${host}"
  docker exec swg-project-envoy-a-1 getent hosts "$host" || return 1
}

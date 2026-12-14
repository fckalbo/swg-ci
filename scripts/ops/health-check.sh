#!/usr/bin/env bash
# Probe public health endpoints for the HA stack (adjust URLs via env).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"
# Data-plane address (HAProxy :80/:443 binds only here, never loopback): env, else deploy-written file.
if [[ -z "${SWG_DATA_IP:-}" && -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  SWG_DATA_IP="$(sed -n 's/^SWG_DATA_IP=//p' "${ROOT}/config/dynamic/appliance-lan-ip.env" | tail -1 | tr -d '"'"'"' \r')"
fi
HAPROXY_URL="${HAPROXY_URL:-http://${SWG_DATA_IP:-127.0.0.1}:80}"
PROM_URL="${PROMETHEUS_URL:-http://127.0.0.1:9090}"
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
ADMIN_UI_SCHEME="$(amastan_admin_ui_scheme)"
ADMIN_UI_PORT=8080
ADMIN_UI_CURL_ARGS=()
if [[ "${ADMIN_UI_SCHEME}" == "https" ]]; then
  ADMIN_UI_PORT=8443
  [[ -r "${ROOT}/certs/ca.crt" ]] || { echo "ERROR: Pilot CA missing: ${ROOT}/certs/ca.crt" >&2; exit 2; }
  ADMIN_UI_CURL_ARGS=(--cacert "${ROOT}/certs/ca.crt")
fi
GRAFANA_URL="${GRAFANA_URL:-${ADMIN_UI_SCHEME}://${MGMT_IP}:${ADMIN_UI_PORT}/grafana}"
# Unified compose: Keycloak is always http://127.0.0.1:8090 on the host (single + HA).
# Set KEYCLOAK_URL to override. If unset, try 8090 then legacy 8080.
LOKI_URL="${LOKI_URL:-http://127.0.0.1:3100}"
CERT_ROTATOR_URL="${CERT_ROTATOR_URL:-http://127.0.0.1:9099}"

check() {
  local name="$1" url="$2" extra=("${@:3}")
  local code
  if code="$(curl -g -sS -o /dev/null -w '%{http_code}' "${extra[@]}" --connect-timeout 3 --max-time 8 "$url" 2>/dev/null)"; then
    if [[ "$code" =~ ^2|3 ]]; then
      printf '%-22s %-8s %s\n' "$name" "OK($code)" "$url"
    else
      printf '%-22s %-8s %s\n' "$name" "WARN($code)" "$url"
    fi
  else
    printf '%-22s %-8s %s\n' "$name" "DOWN" "$url"
  fi
}

# Probe Keycloak master realm. Order: KEYCLOAK_URL (if set), then 8090, then legacy 8080.
# Stale KEYCLOAK_URL in the environment still falls through to the common ports.
check_keycloak() {
  local name="$1"
  local -a bases=()
  _kc_add_base() {
    local x="${1%/}"
    local y
    for y in "${bases[@]}"; do
      [[ "$y" == "$x" ]] && return 0
    done
    bases+=("$x")
  }
  [[ -n "${KEYCLOAK_URL:-}" ]] && _kc_add_base "$KEYCLOAK_URL"
  _kc_add_base "http://127.0.0.1:8090"
  _kc_add_base "http://127.0.0.1:8080"
  local base url code tried=()
  for base in "${bases[@]}"; do
    url="${base}/realms/master"
    tried+=("$url")
    if code="$(curl -g -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 8 "$url" 2>/dev/null)"; then
      if [[ "$code" =~ ^2|3 ]]; then
        printf '%-22s %-8s %s\n' "$name" "OK($code)" "$url"
        return 0
      fi
    fi
  done
  printf '%-22s %-8s %s\n' "$name" "DOWN" "${tried[*]}"
}

echo "AI-SWG health sweep (repo: $ROOT)"
echo "----------------------------------------------"
printf '%-22s %-8s %s\n' "COMPONENT" "STATUS" "URL"
echo "----------------------------------------------"

# Sidecar: HA publishes sidecar-a on 8010; single profile uses 8000. Set SIDECAR_URL to force one URL.
check_sidecar_health() {
  local name="$1"
  local -a urls=()
  if [[ -n "${SIDECAR_URL:-}" ]]; then
    urls+=("${SIDECAR_URL}/health")
  else
    urls+=("http://127.0.0.1:8010/health" "http://127.0.0.1:8000/health")
  fi
  local u code
  for u in "${urls[@]}"; do
    if code="$(curl -g -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 8 "$u" 2>/dev/null)"; then
      if [[ "$code" =~ ^2|3 ]]; then
        printf '%-22s %-8s %s\n' "$name" "OK($code)" "$u"
        return 0
      fi
    fi
  done
  printf '%-22s %-8s %s\n' "$name" "DOWN" "${urls[*]}"
}

check_sidecar_metrics() {
  local name="$1"
  local -a urls=()
  if [[ -n "${SIDECAR_URL:-}" ]]; then
    urls+=("${SIDECAR_URL}/metrics")
  else
    urls+=("http://127.0.0.1:8010/metrics" "http://127.0.0.1:8000/metrics")
  fi
  local u code
  for u in "${urls[@]}"; do
    if code="$(curl -g -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 8 "$u" 2>/dev/null)"; then
      if [[ "$code" =~ ^2|3 ]]; then
        printf '%-22s %-8s %s\n' "$name" "OK($code)" "$u"
        return 0
      fi
    fi
  done
  printf '%-22s %-8s %s\n' "$name" "DOWN" "${urls[*]}"
}

check_sidecar_health "Sidecar /health"
check_sidecar_metrics "Sidecar /metrics"
check "HAProxy /" "$HAPROXY_URL/" -H "Host: health-check.local"
check "Prometheus /-/healthy" "$PROM_URL/-/healthy"
check "Grafana /api/health" "$GRAFANA_URL/api/health" "${ADMIN_UI_CURL_ARGS[@]}"
check_keycloak "Keycloak /realms/master"
check "Loki /ready" "$LOKI_URL/ready"
check "Cert rotator /healthz" "$CERT_ROTATOR_URL/healthz"

echo "----------------------------------------------"
echo "Done. WARN/DOWN usually means the stack is stopped or a port was changed."
echo "Tip: full smoke (compose + this script + pytest + admin-ui build) → bash scripts/ops/verify-stack.sh"

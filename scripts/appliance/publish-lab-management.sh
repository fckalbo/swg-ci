#!/usr/bin/env bash
# Publish Grafana/Prometheus/Admin UI/Keycloak for WinVM01 and other lab LAN clients.
# Run on the appliance (swg@192.168.122.78). HTTP only — lab network.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

LAB_IP="${SWG_LAB_IP:-192.168.122.79}"
ADMIN_UI_PORT="${ADMIN_UI_PORT:-8080}"

COMPOSE_FILES=(
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
)
[[ -f docker-compose.lab-test.yml ]] && COMPOSE_FILES+=(-f docker-compose.lab-test.yml)
[[ -f compose/archive/docker-compose.ha-data.yml ]] && COMPOSE_FILES+=(-f compose/archive/docker-compose.ha-data.yml)

COMPOSE=(docker compose -p swg-project "${COMPOSE_FILES[@]}"
  --profile appliance --profile ha --profile ha-sp --profile ha-redundant)

ok() { echo "OK: $*"; }
section() { printf '\n==> %s\n' "$1"; }

section "Grafana operator path (do not republish leftover :3001)"
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
GRAFANA_URL="http://${MGMT_IP}:8080/grafana/"
# Leftover HostPort :3001 is retired. Never docker run -p 0.0.0.0:3001:3000.
if docker ps --format '{{.Names}}' | grep -q '^swg-project-grafana_ha-1$'; then
  if curl -sfL --max-time 5 "${GRAFANA_URL}" >/dev/null; then
    ok "Grafana ${GRAFANA_URL} (no HostPort :3001)"
  else
    echo "WARN: grafana_ha up but ${GRAFANA_URL} not ready" >&2
  fi
else
  echo "WARN: grafana_ha not running — start via compose, do not bind :3001" >&2
fi

section "Observability LAN forward (Prometheus :9090)"
# Grafana has no HostPort. Operator path is Admin UI /grafana/.
FORWARD_LOG="${HOME}/lab-port-forward.log"
start_forward() {
  local port="$1"
  if ss -ltn | grep -q ":${port} .*0.0.0.0"; then
    ok "port ${port} already listening on LAN"
    return 0
  fi
  nohup python3 "${ROOT}/scripts/appliance/lab-port-forward.py" --port "${port}" \
    >>"${FORWARD_LOG}" 2>&1 &
  sleep 1
}
start_forward 9090
if curl -sfL --max-time 5 "${GRAFANA_URL}" >/dev/null; then
  ok "Grafana ${GRAFANA_URL}"
else
  echo "WARN: Grafana not reachable at ${GRAFANA_URL}" >&2
fi
if curl -sf --max-time 5 "http://${LAB_IP}:9090/-/healthy" >/dev/null; then
  ok "Prometheus http://${LAB_IP}:9090"
else
  echo "WARN: Prometheus not reachable on LAN — see ${FORWARD_LOG}" >&2
fi

section "Keycloak hostname (LAN redirects)"
"${COMPOSE[@]}" up -d --no-deps keycloak 2>/dev/null || docker start swg-project-keycloak-1 2>/dev/null || true
sleep 8
if curl -sfI --max-time 5 "http://${LAB_IP}:8090/" | grep -qi "location:.*${LAB_IP}"; then
  ok "Keycloak redirects use ${LAB_IP}"
else
  ok "Keycloak http://${LAB_IP}:8090 (use HTTP not HTTPS)"
fi

section "Admin UI production container (:${ADMIN_UI_PORT})"
"${COMPOSE[@]}" up -d --build admin-ui 2>/dev/null || "${COMPOSE[@]}" up -d admin-ui
if [[ "${ADMIN_UI_LAN:-1}" == "1" ]]; then
  start_forward "${ADMIN_UI_PORT}"
fi
if curl -sf --max-time 10 "http://127.0.0.1:${ADMIN_UI_PORT}/" >/dev/null; then
  ok "Admin UI http://${LAB_IP}:${ADMIN_UI_PORT} (static prod bundle — no source)"
else
  echo "WARN: Admin UI not ready on :${ADMIN_UI_PORT} — check docker logs swg-project-admin-ui-1" >&2
fi
pkill -f "vite.*5173" 2>/dev/null || true

section "WinVM01 URLs (HTTP only)"
cat <<EOF
  Admin UI:    http://${LAB_IP}:${ADMIN_UI_PORT}
  Keycloak:    http://${LAB_IP}:8090/admin/   (realm ai-swg, admin / see .env)
  Grafana:     http://${MGMT_IP}:8080/grafana/  (leftover :3001 HostPort removed)
  Prometheus:  http://${LAB_IP}:9090/query
  Sidecar API: http://${LAB_IP}:8010  (localhost-only unless published separately)
EOF

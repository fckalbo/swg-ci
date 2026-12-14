#!/usr/bin/env bash
# Deploy operator-password confirm/current-password changes (host-agent + sidecar + admin-ui).
set -euo pipefail
ROOT=/home/swg/swg-project
cd "$ROOT"

if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  export ADMIN_DEV_PASSWORD
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] || { echo "ERROR: ADMIN_DEV_PASSWORD missing"; exit 1; }

run_root() {
  if [[ "${EUID:-0}" -eq 0 ]]; then
    "$@"
    return
  fi
  # Operator password (same as SSH/sudo) — set OPERATOR_PASSWORD or fall back to lab default.
  local pass="${OPERATOR_PASSWORD:-${ADMIN_DEV_PASSWORD:-}}"
  if [[ -z "${pass}" ]]; then
    echo "ERROR: need root or OPERATOR_PASSWORD for host-agent install" >&2
    exit 1
  fi
  printf '%s\n' "${pass}" | sudo -S -p '' "$@"
}

echo "==> sync host-agent package"
run_root rsync -a --delete "${ROOT}/host-agent/swg_host_agent/" /opt/ai-swg/host-agent/swg_host_agent/
run_root systemctl restart swg-host-agent.service
sleep 1
systemctl is-active swg-host-agent.service && echo "host-agent active"

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> rebuild sidecar-a + admin-ui"
"${HA_COMPOSE[@]}" build sidecar-a admin-ui
export ADMIN_UI_BIND="${ADMIN_UI_BIND:-${SWG_MGMT_IP:-192.168.122.78}}"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a admin-ui

echo "==> health"
for _ in $(seq 1 40); do
  curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null && break
  sleep 1
done
curl -sf --max-time 5 http://127.0.0.1:8010/health >/dev/null && echo "sidecar OK"
curl -sf --max-time 5 http://127.0.0.1:8080/ >/dev/null && echo "admin-ui OK"
echo "deploy-ssh-password-prefs: done"

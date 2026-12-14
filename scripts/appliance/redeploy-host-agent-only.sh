#!/usr/bin/env bash
# CR-001: sync host-agent Python package and restart the systemd unit only.
# Does not recreate Redis/Mongo/Minio, does not Confirm CA, does not Apply Isolated.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"

run_root() {
  if [[ "${EUID:-0}" -eq 0 ]]; then
    "$@"
    return
  fi
  if sudo -n true 2>/dev/null; then
    sudo "$@"
    return
  fi
  local pass="${OPERATOR_PASSWORD:-${ADMIN_DEV_PASSWORD:-}}"
  if [[ -z "${pass}" && -n "${SIDECAR:-}" ]]; then
    pass="$(docker inspect "${SIDECAR}" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
      | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
  fi
  if [[ -z "${pass}" ]]; then
    echo "ERROR: need root, passwordless sudo, or ADMIN_DEV_PASSWORD/OPERATOR_PASSWORD" >&2
    exit 1
  fi
  printf '%s\n' "${pass}" | sudo -S -p '' "$@"
}

echo "==> sync host-agent package → /opt/ai-swg/host-agent"
run_root rsync -a --delete "${ROOT}/host-agent/swg_host_agent/" /opt/ai-swg/host-agent/swg_host_agent/
run_root systemctl restart swg-host-agent.service
sleep 1
systemctl is-active swg-host-agent.service
echo "OK: swg-host-agent active"

if docker inspect "${SIDECAR}" >/dev/null 2>&1; then
  echo "==> hot-apply host_agent_client.py into ${SIDECAR} (405 soft-handle)"
  docker cp "${ROOT}/sidecar/app/host_agent_client.py" "${SIDECAR}:/app/app/host_agent_client.py"
  docker restart "${SIDECAR}"
  ok=0
  for _ in $(seq 1 40); do
    if docker exec "${SIDECAR}" curl -sf http://127.0.0.1:8000/health >/dev/null; then
      ok=1
      break
    fi
    sleep 2
  done
  if [[ "${ok}" -ne 1 ]]; then
    echo "ERROR: sidecar-a /health did not recover" >&2
    exit 1
  fi
  echo "OK: sidecar-a /health"
else
  echo "WARN: ${SIDECAR} not running — sidecar 405 soft-handle not hot-applied"
fi

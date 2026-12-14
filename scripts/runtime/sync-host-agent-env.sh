#!/usr/bin/env bash
# Sync SWG_HOST_AGENT_TOKEN from sidecar .env to /etc/swg/host-agent.env (run as root).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SWG_GROUP="${SWG_GROUP:-ai-swg-agent}"

if [[ "${EUID:-0}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

if grep -q '^SWG_HOST_AGENT_TOKEN=' "${ROOT}/.env" 2>/dev/null; then
  token="$(grep '^SWG_HOST_AGENT_TOKEN=' "${ROOT}/.env" | cut -d= -f2-)"
else
  token=""
fi

tmp="$(mktemp)"
trap 'rm -f "${tmp}"' EXIT
printf '%s\n' "# Synced from ${ROOT}/.env by sync-host-agent-env.sh" "SWG_HOST_AGENT_TOKEN=${token}" >"${tmp}"
install -d -m 0755 /etc/swg
install -m 0640 -o root -g "${SWG_GROUP}" "${tmp}" /etc/swg/host-agent.env 2>/dev/null \
  || install -m 0640 "${tmp}" /etc/swg/host-agent.env
if systemctl is-enabled swg-host-agent.service >/dev/null 2>&1; then
  systemctl restart swg-host-agent.service 2>/dev/null || true
fi

echo "sync-host-agent-env: OK"

#!/usr/bin/env bash
# Install swg-host-agent systemd unit and Python package (run as root on appliance).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SWG_GROUP="${SWG_GROUP:-ai-swg-agent}"

if [[ "${EUID:-0}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

section() { printf '\n==> %s\n' "$1"; }

section "Install host-agent Python dependencies"
python3 -m pip install --break-system-packages -q -r "${ROOT}/host-agent/requirements.txt"

section "Install swg_host_agent package (editable path)"
install -d -m 0755 /opt/ai-swg/host-agent
rsync -a --delete "${ROOT}/host-agent/swg_host_agent/" /opt/ai-swg/host-agent/swg_host_agent/
PYTHONPATH_FILE="/etc/ai-swg/host-agent-pythonpath.conf"
echo "PYTHONPATH=/opt/ai-swg/host-agent" >"${PYTHONPATH_FILE}"

section "Runtime directories"
if ! getent group "${SWG_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${SWG_GROUP}"
fi
TMPFILES="/etc/tmpfiles.d/ai-swg-run.conf"
cat >"${TMPFILES}" <<EOF
# AI-SWG shared runtime (UDS + DLP spool) — recreated on boot under /run tmpfs
d /run/ai-swg 0750 root ${SWG_GROUP} -
d /run/ai-swg/spool 0750 root ${SWG_GROUP} -
EOF
systemd-tmpfiles --create "${TMPFILES}" 2>/dev/null || true
install -d -m 0750 -o root -g "${SWG_GROUP}" /run/ai-swg
install -d -m 0750 -o root -g "${SWG_GROUP}" /var/lib/ai-swg/network

section "host-agent environment"
mkdir -p /etc/swg /etc/ai-swg
if [[ ! -f /etc/swg/host-agent.env ]]; then
  cat >/etc/swg/host-agent.env <<'EOF'
# Set SWG_HOST_AGENT_TOKEN to match sidecar .env when enabling UDS auth.
SWG_HOST_AGENT_TOKEN=
EOF
fi
chmod 0640 /etc/swg/host-agent.env
chown root:"${SWG_GROUP}" /etc/swg/host-agent.env

section "systemd unit"
install -m 0644 "${ROOT}/config/systemd/swg-host-agent.service" /etc/systemd/system/swg-host-agent.service
# Inject PYTHONPATH for systemd
mkdir -p /etc/systemd/system/swg-host-agent.service.d
cat >/etc/systemd/system/swg-host-agent.service.d/pythonpath.conf <<EOF
[Service]
Environment=PYTHONPATH=/opt/ai-swg/host-agent
EOF

systemctl daemon-reload
systemctl enable swg-host-agent.service
systemctl restart swg-host-agent.service || {
  echo "WARN: swg-host-agent failed to start — check journalctl -u swg-host-agent" >&2
}

section "install-host-agent.sh complete"
systemctl is-active swg-host-agent.service || true

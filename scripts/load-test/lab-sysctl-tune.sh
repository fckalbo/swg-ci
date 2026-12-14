#!/usr/bin/env bash
# Optional host network tuning for high-concurrency lab load tests (requires sudo).
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

SYSCTL_CONF=/etc/sysctl.d/99-swg-lab.conf
cat >"$SYSCTL_CONF" <<'EOF'
# SWG lab appliance — high connection concurrency
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 4096
EOF
sysctl --system >/dev/null
echo "OK: applied $SYSCTL_CONF"

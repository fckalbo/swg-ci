#!/usr/bin/env bash
# Install first-boot DHCP netplan systemd unit (run once as root on appliance).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "${EUID:-0}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

install -d -m 0755 /var/lib/ai-swg
chmod +x "$ROOT/scripts/runtime/first-boot-netplan.sh"
chmod +x "$ROOT/scripts/runtime/appliance-bootstrap-network.sh"
install -m 0644 "$ROOT/config/systemd/ai-swg-first-boot-netplan.service" \
  /etc/systemd/system/ai-swg-first-boot-netplan.service
grep -q 'scripts/runtime/appliance-bootstrap-network.sh' \
  /etc/systemd/system/ai-swg-first-boot-netplan.service
test -x "$ROOT/scripts/runtime/appliance-bootstrap-network.sh"
systemctl daemon-reload
systemctl enable ai-swg-first-boot-netplan.service
echo "install-first-boot-netplan.sh: enabled ai-swg-first-boot-netplan.service"

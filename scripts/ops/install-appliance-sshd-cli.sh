#!/usr/bin/env bash
# Optional system-wide SSH CLI (requires sudo). User-level installer preferred for lab.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

install -d /etc/swg
install -m 644 "${ROOT}/scripts/ops/swg-system-shell.rc" /etc/swg/swg-system-shell.rc
install -m 644 "${ROOT}/scripts/ops/sshd-swg-cli.conf" /etc/ssh/sshd_config.d/50-swg-cli.conf
getent group swg-cli >/dev/null || groupadd swg-cli
usermod -aG swg-cli swg 2>/dev/null || true
if [[ ! -f /etc/swg/shell-gate ]]; then
  echo "Create /etc/swg/shell-gate with: python3 -c \"import crypt,getpass; print(crypt.crypt(getpass.getpass(), crypt.METHOD_SHA512))\""
fi
systemctl reload sshd || service ssh reload
echo "Installed system-wide swg-cli ForceCommand for group swg-cli"

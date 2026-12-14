#!/usr/bin/env bash
#
# Install Docker Engine (official docker-ce) on Ubuntu/derivative after removing Snap Docker.
# Run: sudo bash scripts/host/install_docker_engine_ubuntu.sh
#
# Fixes: "dial unix /var/run/docker.sock: connect: no such file or directory"
#
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Run as root: sudo bash $0"
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This script expects apt-get (Ubuntu/Debian family)."
  exit 1
fi

. /etc/os-release
# Mint/Pop!_OS sometimes set VERSION_CODENAME differently; prefer Ubuntu codename when present
CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
if [[ -z "$CODENAME" ]]; then
  echo "Could not detect distro codename from /etc/os-release."
  exit 1
fi

echo "==> Removing distro/docker.io packages if present (avoid conflicts with docker-ce)"
apt-get remove -y docker docker-engine docker.io containerd runc 2>/dev/null || true

# Ubuntu ships docker-compose-v2 under /usr/libexec/docker/cli-plugins/docker-compose — same path as Docker's
# docker-compose-plugin; dpkg will abort unless we remove the distro package first.
echo "==> Removing docker-compose-v2 if present (conflicts with Docker docker-compose-plugin)"
apt-get remove -y docker-compose-v2 2>/dev/null || true

echo "==> Fixing any interrupted dpkg state"
DEBIAN_FRONTEND=noninteractive apt-get install -f -y 2>/dev/null || true

echo "==> Installing prerequisites"
apt-get update
apt-get install -y ca-certificates curl

echo "==> Adding Docker's official apt repository"
install -m 0755 -d /etc/apt/keyrings
curl -fsSL "https://download.docker.com/linux/ubuntu/gpg" -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${CODENAME} stable" \
  > /etc/apt/sources.list.d/docker.list

echo "==> Installing Docker Engine + Compose plugin"
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

echo "==> Enabling and starting Docker"
systemctl daemon-reload
systemctl enable docker.service
systemctl start docker.service

# Socket activation (some setups): ensure socket unit exists and is active
if systemctl list-unit-files docker.socket >/dev/null 2>&1; then
  systemctl enable docker.socket 2>/dev/null || true
  systemctl start docker.socket 2>/dev/null || true
fi

sleep 1
if [[ ! -S /var/run/docker.sock ]]; then
  echo "ERROR: /var/run/docker.sock still missing after start."
  echo "Check: sudo systemctl status docker --no-pager"
  echo "Logs:   sudo journalctl -u docker -n 50 --no-pager"
  exit 1
fi

echo "==> Smoke test"
docker run --rm hello-world

echo ""
echo "OK: Docker Engine is running. Next:"
echo "  Confirm GOBLIN_HOP_URL and hop credentials in .env before enabling mod-rbi"

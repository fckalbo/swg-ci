#!/usr/bin/env bash
# Non-root check: is Docker CLI talking to a running daemon?
set -euo pipefail

if ! command -v docker >/dev/null 2>&1; then
  echo "FAIL: docker CLI not found. Install with: sudo bash scripts/host/install_docker_engine_ubuntu.sh"
  exit 1
fi

if docker info >/dev/null 2>&1; then
  echo "OK: Docker daemon is reachable."
  docker version --format '{{.Server.Version}}' 2>/dev/null || true
  exit 0
fi

echo "FAIL: Cannot connect to Docker (no daemon or permission)."
echo ""
if [[ ! -S /var/run/docker.sock ]]; then
  echo "  /var/run/docker.sock is missing → install/start Docker Engine:"
  echo "    sudo bash scripts/host/install_docker_engine_ubuntu.sh"
else
  echo "  Socket exists but docker failed → try:"
  echo "    sudo systemctl status docker"
  echo "    sudo usermod -aG docker \"$USER\"   # then log out and back in"
fi
exit 1

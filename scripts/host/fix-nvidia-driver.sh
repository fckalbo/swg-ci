#!/usr/bin/env bash
# Load NVIDIA kernel module for RTX 4070 Mobile (driver metapackage already installed).
# Run on the host (requires sudo): ./scripts/host/fix-nvidia-driver.sh
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Re-run with sudo: sudo $0" >&2
  exit 1
fi

KVER="$(uname -r)"
echo "==> Kernel ${KVER}"

echo "==> Installing build deps + DKMS (if missing)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y dkms "linux-headers-${KVER}" linux-modules-extra-"${KVER}" 2>/dev/null \
  || apt-get install -y dkms "linux-headers-${KVER}"

echo "==> Reinstalling NVIDIA open driver (builds module for current kernel)"
apt-get install --reinstall -y nvidia-driver-595-open

echo "==> DKMS status"
dkms status || true

echo "==> Loading nvidia module"
modprobe nvidia || true
if ! nvidia-smi; then
  echo ""
  echo "nvidia-smi still failing. Try a reboot after this script:"
  echo "  sudo reboot"
  exit 1
fi

echo ""
echo "OK: NVIDIA driver loaded. Restart Triton with GPU:"
echo "  cd $(cd "$(dirname "$0")/../.." && pwd)"
echo "  docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml \\"
echo "    --profile ha --profile ha-redundant up -d --force-recreate triton"

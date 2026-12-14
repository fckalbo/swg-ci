#!/usr/bin/env bash
# Provision Ubuntu 24.04 LTS VMware/bare-metal host for AI-SWG appliance + Edge AI.
# Idempotent. Run as root on a clean guest.
#
# Automates:
#   - IP forwarding (sysctl)
#   - ai-swg-agent system group + /run/ai-swg/ runtime layout
#   - NVIDIA Container Toolkit runtime hook for Docker
#   - Docker engine + compose v2
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

SWG_USER="${SWG_USER:-ai-swg}"
SWG_GROUP="${SWG_GROUP:-ai-swg-agent}"
RUN_DIR="/run/ai-swg"
STATE_DIR="/etc/ai-swg"
TMPFILES="/etc/tmpfiles.d/ai-swg-run.conf"

section() { printf '\n==> %s\n' "$1"; }

if [[ "${EUID:-0}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

section "Base packages (netplan, nftables, container runtime)"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  ca-certificates curl gnupg lsb-release \
  netplan.io iproute2 nftables \
  docker.io docker-compose-v2 \
  linux-modules-extra-"$(uname -r)" 2>/dev/null || true

section "System group ${SWG_GROUP} + runtime directories"
if ! getent group "$SWG_GROUP" >/dev/null 2>&1; then
  groupadd --system "$SWG_GROUP"
  echo "Created system group: $SWG_GROUP"
fi
if ! id "$SWG_USER" >/dev/null 2>&1; then
  useradd --system --gid "$SWG_GROUP" --home-dir /var/lib/ai-swg --shell /usr/sbin/nologin "$SWG_USER" || true
fi

cat >"$TMPFILES" <<EOF
# AI-SWG shared runtime (UDS + DLP spool) — recreated on boot under /run tmpfs
d ${RUN_DIR} 0750 root ${SWG_GROUP} -
d ${RUN_DIR}/spool 0750 root ${SWG_GROUP} -
EOF
systemd-tmpfiles --create "$TMPFILES"

install -d -m 0750 -o root -g "$SWG_GROUP" "$RUN_DIR" "${RUN_DIR}/spool" "$STATE_DIR/network"
install -d -m 0750 -o root -g "$SWG_GROUP" /var/lib/ai-swg/quarantine
install -d -m 0755 /var/lib/ai-swg/models

section "Kernel IP forwarding (appliance / staging default ON)"
cat >/etc/sysctl.d/99-ai-swg-forwarding.conf <<'EOF'
# AI-SWG appliance — required for dual-NIC routing and Phase 3 TProxy.
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.ipv4.conf.all.rp_filter=1
EOF
sysctl -p /etc/sysctl.d/99-ai-swg-forwarding.conf >/dev/null

section "NVIDIA driver (550+ series) + Container Toolkit"
if ! command -v nvidia-smi >/dev/null 2>&1; then
  if command -v ubuntu-drivers >/dev/null 2>&1; then
    ubuntu-drivers install --gpgpu 2>/dev/null || ubuntu-drivers autoinstall 2>/dev/null || true
  fi
fi

if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi >/dev/null 2>&1; then
  if ! dpkg -s nvidia-container-toolkit >/dev/null 2>&1; then
    curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey \
      | gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
    curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
      | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' \
      > /etc/apt/sources.list.d/nvidia-container-toolkit.list
    apt-get update
    apt-get install -y nvidia-container-toolkit || echo "WARN: nvidia-container-toolkit install skipped" >&2
  fi
  if command -v nvidia-ctk >/dev/null 2>&1; then
    nvidia-ctk runtime configure --runtime=docker
  fi
else
  rm -f /etc/apt/sources.list.d/nvidia-container-toolkit.list 2>/dev/null || true
  echo "WARN: no GPU — skipping NVIDIA Container Toolkit (enable after PCI passthrough + reboot)" >&2
fi
systemctl enable docker
systemctl restart docker

section "Docker NVIDIA runtime hook (GPU via capabilities — no --privileged)"
mkdir -p /etc/docker
if [[ ! -f /etc/docker/daemon.json ]] || ! grep -q '"nvidia"' /etc/docker/daemon.json 2>/dev/null; then
  cat >/etc/docker/daemon.json <<'EOF'
{
  "runtimes": {
    "nvidia": {
      "path": "nvidia-container-runtime",
      "runtimeArgs": []
    }
  }
}
EOF
  systemctl restart docker
fi

section "Verify GPU visibility (non-fatal if passthrough pending reboot)"
if command -v nvidia-smi >/dev/null 2>&1; then
  nvidia-smi || echo "WARN: nvidia-smi failed — reboot after driver install" >&2
  docker run --rm --gpus all nvidia/cuda:12.4.1-base-ubuntu22.04 nvidia-smi 2>/dev/null \
    || echo "WARN: GPU container probe skipped (no GPU or toolkit pending)" >&2
else
  echo "WARN: nvidia-smi not found — install GPU driver or assign PCI passthrough in VMware" >&2
fi

section "First-boot DHCP netplan (evaluator portability)"
if [[ -x "${ROOT}/scripts/runtime/install-first-boot-netplan.sh" ]]; then
  "${ROOT}/scripts/runtime/install-first-boot-netplan.sh" || true
fi

section "Privileged host network agent (Phase 1)"
if [[ -x "${ROOT}/scripts/runtime/install-host-agent.sh" ]]; then
  "${ROOT}/scripts/runtime/install-host-agent.sh" || true
fi

section "Provision complete"
echo ""
echo "Host ready. Next on this VM:"
echo "  git clone <repo> && cd swg-project"
echo "  cp .env.example .env"
echo "  ./scripts/archive/eval-staging/deploy-vmware-staging.sh up"
echo ""
echo "Runtime IPC path: ${RUN_DIR}/ (group: ${SWG_GROUP})"

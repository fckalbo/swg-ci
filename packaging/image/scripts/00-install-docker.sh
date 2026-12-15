#!/usr/bin/env bash
# Packer provisioner — Docker CE for Ubuntu 24.04 noble (pinned + containerd image store).
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=00-install-docker.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

export DEBIAN_FRONTEND=noninteractive

if command -v docker >/dev/null 2>&1; then
  echo "00-install-docker: docker already present"
  amastan_ensure_docker_running
  exit 0
fi

amastan_apt_get update -qq
amastan_apt_get install -y -qq ca-certificates curl gnupg
install -d -m 0755 /etc/apt/keyrings
if [[ ! -f /etc/apt/keyrings/docker.gpg ]]; then
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
fi

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "${VERSION_CODENAME}") stable" \
  > /etc/apt/sources.list.d/docker.list

amastan_apt_get update -qq

VERSIONS_FILE="/opt/amastan/packaging/image/docker-engine-versions.env"
if [[ ! -f $VERSIONS_FILE ]]; then
  VERSIONS_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/docker-engine-versions.env"
fi
if [[ -f $VERSIONS_FILE ]]; then
  # shellcheck disable=SC1090
  source "$VERSIONS_FILE"
fi

pkgs=(docker-ce docker-ce-cli containerd.io docker-compose-plugin zstd)
if [[ -n ${AMASTAN_DOCKER_CE_VERSION:-} ]]; then
  pkgs=(
    "docker-ce=${AMASTAN_DOCKER_CE_VERSION}"
    "docker-ce-cli=${AMASTAN_DOCKER_CE_CLI_VERSION:-$AMASTAN_DOCKER_CE_VERSION}"
    "containerd.io=${AMASTAN_CONTAINERD_IO_VERSION:?set in docker-engine-versions.env}"
    "docker-compose-plugin=${AMASTAN_DOCKER_COMPOSE_PLUGIN_VERSION:?set in docker-engine-versions.env}"
    zstd
  )
fi
amastan_apt_get install -y -qq "${pkgs[@]}"

install -d -m 0755 /etc/docker
cat >/etc/docker/daemon.json <<'EOF'
{
  "features": {
    "containerd-snapshotter": true
  }
}
EOF

systemctl enable docker.service 2>/dev/null || true
systemctl restart docker.service 2>/dev/null || amastan_ensure_docker_running

if docker info -f '{{index .DriverStatus 0 1}}' 2>/dev/null | grep -q containerd.snapshotter; then
  echo "00-install-docker: containerd image store enabled"
else
  echo "00-install-docker: WARN: containerd image store not active after daemon.json" >&2
fi

echo "00-install-docker: OK"
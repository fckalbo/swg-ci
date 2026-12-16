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

# W4 exit: the containerd image store lives on the Docker volume, the one that grows with the disk
# (grow-root / grow-later extend vg0/docker), never on the fixed /var. Docker 29 keeps every product
# image in containerd (containerd-snapshotter below), so both image sets of an update live here.
CONTAINERD_ROOT=/var/lib/docker/containerd-store
mountpoint -q /var/lib/docker || die "/var/lib/docker is not its own volume (W4-HW-d layout expected)"
install -d -m 0711 "$CONTAINERD_ROOT"
install -d -m 0755 /etc/containerd
printf '%s\n' \
  '# Amastan appliance (W4 exit): containerd store on the Docker volume, which grows with the disk.' \
  'version = 2' \
  "root = \"$CONTAINERD_ROOT\"" \
  'disabled_plugins = ["cri"]' >/etc/containerd/config.toml
install -d -m 0755 /etc/systemd/system/containerd.service.d
printf '%s\n' \
  '[Unit]' \
  '# The image store is on the Docker volume: never start containerd on the bare mount point.' \
  "RequiresMountsFor=$CONTAINERD_ROOT" >/etc/systemd/system/containerd.service.d/amastan-store.conf
systemctl daemon-reload
systemctl restart containerd.service
got_root=$(containerd config dump 2>/dev/null | awk -F' = ' '$1 == "root" {gsub(/"/, "", $2); print $2; exit}')
[[ $got_root == "$CONTAINERD_ROOT" ]] || die "containerd root is '${got_root}', not $CONTAINERD_ROOT"
# The package's first start made an empty store at the default path; remove it so none is left on /var.
rm -rf /var/lib/containerd
[[ ! -e /var/lib/containerd ]] || die "/var/lib/containerd still present"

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
[[ ! -e /var/lib/containerd ]] || die "Docker recreated /var/lib/containerd: the image store must stay on the Docker volume"
echo "00-install-docker: containerd store $CONTAINERD_ROOT on $(df --output=source "$CONTAINERD_ROOT" | tail -1)"

echo "00-install-docker: OK"
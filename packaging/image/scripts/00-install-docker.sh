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
  # W6R-ENVOY-REACH: a re-run, or a base image with Docker, still gets the address pools (the pools only;
  # Docker restarts only if daemon.json changed). See lib-provision.sh.
  amastan_docker_pin_address_pools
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

# Engine pins, uploaded into build staging by packer.pkr.hcl. A build without them would silently take
# the newest packages (it did until W4 exit: the file was looked up where it never was).
VERSIONS_FILE=/var/lib/amastan-build/docker-engine-versions.env
[[ -f $VERSIONS_FILE ]] || die "missing $VERSIONS_FILE: the Docker engine must be pinned"
# shellcheck disable=SC1090
source "$VERSIONS_FILE"
pkgs=(
  "docker-ce=${AMASTAN_DOCKER_CE_VERSION:?set in docker-engine-versions.env}"
  "docker-ce-cli=${AMASTAN_DOCKER_CE_CLI_VERSION:?set in docker-engine-versions.env}"
  "docker-ce-rootless-extras=${AMASTAN_DOCKER_CE_ROOTLESS_EXTRAS_VERSION:?set in docker-engine-versions.env}"
  "containerd.io=${AMASTAN_CONTAINERD_IO_VERSION:?set in docker-engine-versions.env}"
  "docker-compose-plugin=${AMASTAN_DOCKER_COMPOSE_PLUGIN_VERSION:?set in docker-engine-versions.env}"
  "docker-buildx-plugin=${AMASTAN_DOCKER_BUILDX_PLUGIN_VERSION:?set in docker-engine-versions.env}"
  zstd
)
amastan_apt_get install -y -qq "${pkgs[@]}"
for pv in "${pkgs[@]}"; do
  [[ $pv == *=* ]] || continue
  got=$(dpkg-query -W -f='${Version}' "${pv%%=*}" 2>/dev/null) || die "${pv%%=*} not installed"
  [[ $got == "${pv#*=}" ]] || die "${pv%%=*} is $got, pinned ${pv#*=}"
done

# W4 exit: the containerd image store lives on the Docker volume, the one that grows with the disk
# (grow-root / grow-later extend vg0/docker), never on the fixed /var. Docker 29 keeps every product
# image in containerd (containerd-snapshotter below), so both image sets of an update live here.
CONTAINERD_ROOT=/var/lib/docker/containerd-store
mountpoint -q /var/lib/docker || die "/var/lib/docker is not its own volume (W4-HW-d layout expected)"
install -d -m 0711 "$CONTAINERD_ROOT"
# Keep the package's own /etc/containerd/config.toml (its format and plugin names match the containerd
# it installed: containerd 2.x refuses the 1.x short name "cri" in a version-2 file) and set only the
# store root, as a top-level key ahead of any [table].
CFG=/etc/containerd/config.toml
[[ -f $CFG ]] || die "containerd.io did not install $CFG"
cfg_tmp=$(mktemp)
{
  printf '%s\n' '# Amastan appliance (W4 exit): containerd store on the Docker volume, which grows with the disk.' \
    "root = \"$CONTAINERD_ROOT\""
  grep -vE '^[[:space:]]*root[[:space:]]*=' "$CFG"
} >"$cfg_tmp"
install -m 0644 "$cfg_tmp" "$CFG"
rm -f "$cfg_tmp"
install -d -m 0755 /etc/systemd/system/containerd.service.d
printf '%s\n' \
  '[Unit]' \
  '# The image store is on the Docker volume: never start containerd on the bare mount point.' \
  "RequiresMountsFor=$CONTAINERD_ROOT" >/etc/systemd/system/containerd.service.d/amastan-store.conf
systemctl daemon-reload
systemctl restart containerd.service || { journalctl -u containerd.service -n 20 --no-pager >&2 || true; die "containerd did not start with root $CONTAINERD_ROOT"; }
# containerd 2.x prints root = '...', 1.x root = "...": strip either quote.
got_root=$(containerd config dump 2>/dev/null | awk -F' = ' '$1 == "root" {gsub(/["\047]/, "", $2); print $2; exit}')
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
# W6R-ENVOY-REACH: Docker's address pools inside 172.16.0.0/12 (lib-provision.sh); Docker restarts once, below.
amastan_docker_pin_address_pools --no-restart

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
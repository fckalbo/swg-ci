#!/usr/bin/env bash
# W4 exit: the containerd image store (Docker 29 containerd-snapshotter) lives on the Docker volume, the one that
# grows with the disk, never on the fixed /var (a Community build left 0.7G for update keep-previous there).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IMG="$REPO_ROOT/packaging/image"
DOCKER_SH="$IMG/scripts/00-install-docker.sh"
USER_DATA="$IMG/http/user-data"
ME=test_w4hwd_containerd_store

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

# 1. containerd root is under the Docker volume's mount point.
grep -q '^CONTAINERD_ROOT=/var/lib/docker/containerd-store$' "$DOCKER_SH" || die "CONTAINERD_ROOT must be /var/lib/docker/containerd-store"
# shellcheck disable=SC2016  # literal source text
grep -qF '"root = \"$CONTAINERD_ROOT\""' "$DOCKER_SH" || die "config.toml must set root = \$CONTAINERD_ROOT"
grep -qF '>/etc/containerd/config.toml' "$DOCKER_SH" || die "00-install-docker.sh must write /etc/containerd/config.toml"
grep -qF "'disabled_plugins = [\"cri\"]'" "$DOCKER_SH" || die "config.toml must keep the package default disabled_plugins = [\"cri\"]"
# shellcheck disable=SC2016
grep -qF '"RequiresMountsFor=$CONTAINERD_ROOT"' "$DOCKER_SH" || die "containerd must require the Docker volume mount"
grep -qF 'mountpoint -q /var/lib/docker || die' "$DOCKER_SH" || die "the build must refuse a layout without the Docker volume"
grep -qF 'containerd config dump' "$DOCKER_SH" || die "the build must check containerd's effective root"
grep -qF 'rm -rf /var/lib/containerd' "$DOCKER_SH" || die "the empty default store on /var must be removed"
[[ $(grep -cF '[[ ! -e /var/lib/containerd ]] || die' "$DOCKER_SH") -ge 2 ]] || \
  die "the build must fail if /var/lib/containerd exists after the move and after Docker starts"

# 2. Order: containerd is reconfigured and restarted before Docker starts with the containerd snapshotter.
python3 - "$DOCKER_SH" <<'PY' || die "containerd store must be configured before daemon.json and the Docker restart"
import sys
s = open(sys.argv[1]).read()
order = ["amastan_apt_get install -y -qq \"${pkgs[@]}\"", ">/etc/containerd/config.toml",
         "systemctl restart containerd.service", "rm -rf /var/lib/containerd",
         "/etc/docker/daemon.json", "systemctl restart docker.service"]
pos = [s.find(x) for x in order]
assert all(p >= 0 for p in pos), list(zip(order, pos))
assert pos == sorted(pos), list(zip(order, pos))
PY

# 3. That mount point is the growable LV (size -1, grow target vg0/docker), not /var.
python3 - "$USER_DATA" <<'PY' || die "user-data: /var/lib/docker must be the growable docker LV"
import re, sys
ud = open(sys.argv[1]).read()
mounts = dict(re.findall(r"type: mount, id: [a-z-]+, device: ([a-z-]+), path: (/[^,}\s]*)", ud))
dev = {path: d for d, path in mounts.items()}
assert dev.get("/var/lib/docker") == "format-docker", dev
fmt = re.search(r"type: format, id: format-docker, volume: (lv-[a-z-]+)", ud).group(1)
lv = re.search(r"type: lvm_partition, id: %s, name: ([a-z]+), volgroup: [a-z0-9-]+, size: (-1|\S+)\}" % fmt, ud)
assert lv and lv.group(1) == "docker" and lv.group(2) == "-1", lv and lv.groups()
assert "/var/lib/containerd" not in dev, "no separate containerd mount expected"
PY
for f in amastan-grow-root amastan-grow-later; do
  grep -q 'vg0/docker' "$IMG/files/$f" || die "$f must grow vg0/docker (the volume holding the image store)"
done

# 4. The build gate measures the store on the Docker volume.
PRE="$IMG/scripts/03-preload-images.sh"
grep -q '^  STORE=/var/lib/docker/containerd-store$' "$PRE" || die "03-preload-images.sh must measure the store on the Docker volume"
grep -qF '(( docker_free_b >= store_b + 2 * GIB ))' "$PRE" || die "03-preload-images.sh must gate the Docker volume"

echo "$ME: OK"

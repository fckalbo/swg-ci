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
grep -q '^CFG=/etc/containerd/config.toml$' "$DOCKER_SH" || die "00-install-docker.sh must edit /etc/containerd/config.toml"
grep -qF '[[ -f $CFG ]] || die' "$DOCKER_SH" || die "the build must refuse a containerd.io without its packaged config"
# Keep the package's own config (format and plugin names match the installed containerd; 2.x refuses the
# 1.x short name "cri" in a version-2 file, which broke the first W4-exit build). Only `root` is set.
grep -qF "grep -vE '^[[:space:]]*root[[:space:]]*=' \"\$CFG\"" "$DOCKER_SH" || die "the package config must be kept, minus any old root line"
if grep -nE "^[[:space:]]*'?(version|disabled_plugins)[[:space:]]*=" "$DOCKER_SH"; then
  die "00-install-docker.sh must not write its own containerd version / disabled_plugins (package config decides)"
fi
# containerd 2.x dumps root = '...' (single quotes), 1.x root = "...".
grep -qF "gsub(/[\"\\047]/, \"\", \$2)" "$DOCKER_SH" || die "the root check must strip single and double quotes"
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
order = ["amastan_apt_get install -y -qq \"${pkgs[@]}\"", "install -m 0644 \"$cfg_tmp\" \"$CFG\"",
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

# 5. The Docker engine is pinned and the pin is enforced (until W4 exit the versions file was looked up where
#    it never was, so every build silently took the newest engine).
PKR="$IMG/packer.pkr.hcl"
VERS="$IMG/docker-engine-versions.env"
grep -q 'destination = "/var/lib/amastan-build/docker-engine-versions.env"' "$PKR" || \
  die "packer must upload docker-engine-versions.env into build staging"
python3 - "$PKR" <<'PY' || die "the versions file must be uploaded before 00-install-docker.sh runs"
import sys
s = open(sys.argv[1]).read()
up = s.find('destination = "/var/lib/amastan-build/docker-engine-versions.env"')
run = s.find('"packaging/image/scripts/00-install-docker.sh"')
assert 0 <= up < run, (up, run)
PY
grep -q '^VERSIONS_FILE=/var/lib/amastan-build/docker-engine-versions.env$' "$DOCKER_SH" || die "00-install-docker.sh must read the staged pins"
grep -qF '[[ -f $VERSIONS_FILE ]] || die' "$DOCKER_SH" || die "a build without pins must fail, not install the newest engine"
python3 - "$DOCKER_SH" "$VERS" <<'PY' || die "every Docker engine package must be installed pinned, and each pin must be set"
import re, sys
sh, vers = open(sys.argv[1]).read(), open(sys.argv[2]).read()
block = re.search(r"^pkgs=\(\n(.*?)^\)", sh, re.S | re.M).group(1)
names = re.findall(r'"([a-z0-9.-]+)=\$\{(AMASTAN_[A-Z_]+):\?', block)
want = {"docker-ce", "docker-ce-cli", "docker-ce-rootless-extras", "containerd.io", "docker-compose-plugin", "docker-buildx-plugin"}
assert {n for n, _ in names} == want, names
bare = [l.strip() for l in block.splitlines() if l.strip() and "=" not in l and l.strip() != "zstd"]
assert not bare, bare
for _, var in names:
    m = re.search(rf"^{var}=(\S+)$", vers, re.M)
    assert m and m.group(1), var
PY
grep -qF "dpkg-query -W -f='\${Version}'" "$DOCKER_SH" || die "installed versions must be checked against the pins"

echo "$ME: OK"

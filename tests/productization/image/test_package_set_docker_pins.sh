#!/usr/bin/env bash
# package-set.txt documents the intentional host package set (installed to /etc/amastan/package-set.txt by
# 04-harden-os.sh). Every Docker engine package that 00-install-docker.sh installs at a pinned version from
# docker-engine-versions.env must be listed there, and every pin in the env file must be installed.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_package_set_docker_pins
PKG_SET="$REPO_ROOT/packaging/image/package-set.txt"
PINS="$REPO_ROOT/packaging/image/docker-engine-versions.env"
INSTALL="$REPO_ROOT/packaging/image/scripts/00-install-docker.sh"
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

for f in "$PKG_SET" "$PINS" "$INSTALL"; do [[ -r $f ]] || die "missing $f"; done

# "name=${AMASTAN_..._VERSION:?...}" lines in the install script: package -> pin variable.
mapfile -t rows < <(sed -n 's/^[[:space:]]*"\([a-z0-9.+-]*\)=\${\(AMASTAN_[A-Z_]*_VERSION\):?.*/\1 \2/p' "$INSTALL")
((${#rows[@]} > 0)) || die "no pinned packages found in $INSTALL"
mapfile -t vars < <(sed -n 's/^\(AMASTAN_[A-Z_]*_VERSION\)=.*/\1/p' "$PINS")
((${#vars[@]} > 0)) || die "no pins found in $PINS"

missing=()
for row in "${rows[@]}"; do
  pkg=${row%% *} var=${row#* }
  grep -qx "$var=[^[:space:]]\+" "$PINS" || die "$INSTALL installs $pkg from $var, which $PINS does not set"
  grep -qx "$pkg" "$PKG_SET" || missing+=("$pkg")
done
for var in "${vars[@]}"; do
  printf '%s\n' "${rows[@]}" | grep -q " $var\$" || die "$PINS pins $var, which $INSTALL never installs"
done
((${#missing[@]} == 0)) || die "package-set.txt omits pinned Docker packages: ${missing[*]}"
printf '%s: OK: %d pinned Docker packages, all in package-set.txt\n' "$ME" "${#rows[@]}"

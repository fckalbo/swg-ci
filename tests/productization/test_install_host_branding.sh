#!/usr/bin/env bash
# Fixture test: install-host-branding.sh --root (idempotent + dry-run + uninstall).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/productization/lib_install_disposable_marker.sh
source "$REPO_ROOT/tests/productization/lib_install_disposable_marker.sh"
install_disposable_marker_etc
INSTALL="$REPO_ROOT/scripts/productization/install-host-branding.sh"
ACCEPT="$REPO_ROOT/scripts/productization/accept-hide-ubuntu.sh"

hash_tree() {
  find "$1" -type f -exec sha256sum {} + 2>/dev/null | sort -k2
}

diff_trees() {
  # Arguments: two sha256sum listings (multi-line strings or file paths).
  local f1 f2
  if [[ -f $1 ]]; then f1=$1; else f1="$TMP/.diff_a"; printf '%s\n' "$1" >"$f1"; fi
  if [[ -f $2 ]]; then f2=$2; else f2="$TMP/.diff_b"; printf '%s\n' "$2" >"$f2"; fi
  if diff -q "$f1" "$f2" >/dev/null 2>&1; then
    return 0
  fi
  echo "tree hash diff (path | before -> after):" >&2
  join -a1 -a2 -e 'MISSING' -o '0,1.2,2.2' -1 2 -2 2 \
    <(awk '{print $2, $1}' "$f1" | LC_ALL=C sort) \
    <(awk '{print $2, $1}' "$f2" | LC_ALL=C sort) \
    | while read -r path h1 h2; do
        [[ "$h1" == "$h2" ]] && continue
        printf '  %s  %s -> %s\n' "$path" "${h1:-MISSING}" "${h2:-MISSING}" >&2
      done
  return 1
}

seed_root() {
  local root=$1
  mkdir -p "$root/etc/default" "$root/etc/update-motd.d"
  printf 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n' >"$root/etc/default/grub"
  printf '#!/bin/sh\necho motd\n' >"$root/etc/update-motd.d/90-test"
  chmod +x "$root/etc/update-motd.d/90-test"
}

bash -n "$INSTALL"
bash -n "$ACCEPT"

TMP=$(mktemp -d)
trap 'cleanup_disposable_marker_etc; rm -rf "$TMP"' EXIT

# --dry-run --root must not modify the tree
ROOT_DRY="$TMP/dry"
seed_root "$ROOT_DRY"
H_DRY_BEFORE=$(hash_tree "$ROOT_DRY")
"$INSTALL" --dry-run --root "$ROOT_DRY" >/dev/null
H_DRY_AFTER=$(hash_tree "$ROOT_DRY")
if [[ "$H_DRY_BEFORE" != "$H_DRY_AFTER" ]]; then
  echo "dry-run --root mutated tree" >&2
  diff_trees "$H_DRY_BEFORE" "$H_DRY_AFTER" || true
  exit 1
fi
# Byte-level: no files should exist beyond seed
file_count=$(find "$ROOT_DRY" -type f | wc -l)
[[ $file_count -eq 2 ]] || {
  echo "dry-run left extra files: count=$file_count" >&2
  find "$ROOT_DRY" -type f >&2
  exit 1
}
echo "PASS: dry-run --root leaves tree unchanged"

# Full install + idempotent second install
ROOT="$TMP/root"
seed_root "$ROOT"
GRUB_BEFORE=$(cat "$ROOT/etc/default/grub")

"$INSTALL" --root "$ROOT" >/dev/null

for want in \
  etc/default/grub.d/99-amastan.cfg \
  usr/share/plymouth/themes/amastan/logo-mark.png \
  usr/local/bin/amastan-tty1 \
  usr/local/bin/amastan-ssh-gate \
  etc/systemd/system/getty@tty1.service.d/amastan.conf \
  etc/systemd/logind.conf.d/amastan.conf \
  etc/ssh/sshd_config.d/amastan.conf; do
  [[ -f "$ROOT/$want" ]] || {
    echo "missing $want" >&2
    exit 1
  }
done

# N4: motd-news units must be masked (symlink to /dev/null) so the box does not
# read degraded an hour after boot when update-motd.d hooks are non-executable.
for unit in motd-news.timer motd-news.service; do
  mask="$ROOT/etc/systemd/system/$unit"
  [[ -L $mask ]] || {
    echo "missing mask symlink for $unit" >&2
    exit 1
  }
  target=$(readlink "$mask")
  [[ $target == /dev/null ]] || {
    echo "$unit mask points at $target, want /dev/null" >&2
    exit 1
  }
done
echo "PASS: motd-news.timer and motd-news.service are masked"

[[ $(stat -c '%a' "$ROOT/usr/local/bin/amastan-ssh-gate") == "755" ]] || {
  echo "bad mode on amastan-ssh-gate" >&2
  exit 1
}

SNAP1="$TMP/snap1"
SNAP2="$TMP/snap2"
hash_tree "$ROOT" >"$SNAP1"
"$INSTALL" --root "$ROOT" >/dev/null
hash_tree "$ROOT" >"$SNAP2"
if ! diff -q "$SNAP1" "$SNAP2" >/dev/null; then
  echo "second install changed the tree" >&2
  diff_trees "$SNAP1" "$SNAP2" || true
  exit 1
fi

# Re-assert masks after the second install: hash_tree only fingerprints regular
# files, so a regression that drops the /dev/null symlinks would still look
# idempotent without this check.
for unit in motd-news.timer motd-news.service; do
  mask="$ROOT/etc/systemd/system/$unit"
  [[ -L $mask ]] || {
    echo "after second install: missing mask symlink for $unit" >&2
    exit 1
  }
  target=$(readlink "$mask")
  [[ $target == /dev/null ]] || {
    echo "after second install: $unit mask points at $target, want /dev/null" >&2
    exit 1
  }
done
echo "PASS: motd-news masks still /dev/null after second install"

"$ACCEPT" --root "$ROOT"

"$INSTALL" --uninstall --root "$ROOT" >/dev/null
GRUB_AFTER=$(cat "$ROOT/etc/default/grub")
[[ "$GRUB_BEFORE" == "$GRUB_AFTER" ]] || {
  echo "uninstall did not restore /etc/default/grub" >&2
  exit 1
}

# Masks were absent before install (.bak-absent) so uninstall must remove them.
for unit in motd-news.timer motd-news.service; do
  mask="$ROOT/etc/systemd/system/$unit"
  if [[ -e $mask || -L $mask ]]; then
    echo "after uninstall: $unit mask still present at $mask" >&2
    exit 1
  fi
done
echo "PASS: motd-news masks removed after uninstall"

# Idempotence stress (200 runs)
echo "running 200 idempotent install cycles..."
i=0
while [[ $i -lt 200 ]]; do
  STRESS="$TMP/stress-$i"
  seed_root "$STRESS"
  "$INSTALL" --root "$STRESS" >/dev/null
  S1="$TMP/s1-$i"
  S2="$TMP/s2-$i"
  hash_tree "$STRESS" >"$S1"
  "$INSTALL" --root "$STRESS" >/dev/null
  hash_tree "$STRESS" >"$S2"
  if ! diff -q "$S1" "$S2" >/dev/null; then
    echo "idempotence failed on iteration $i" >&2
    diff_trees "$S1" "$S2" || true
    exit 1
  fi
  i=$((i + 1))
done
echo "PASS: 200/200 idempotent install cycles"

echo "OK: install-host-branding fixture"
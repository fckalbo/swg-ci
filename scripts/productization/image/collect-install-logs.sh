#!/usr/bin/env bash
# Copy /var/log/installer from a failed qcow2 (needs root + guestmount).
# Usage: collect-install-logs.sh QCOW PATH_OUT
set -euo pipefail

QCOW=${1:?qcow2 path}
OUT=${2:-./installer-logs-from-qcow}

die() { printf 'collect-install-logs: %s\n' "$*" >&2; exit 1; }

command -v guestmount >/dev/null 2>&1 || die "install guestmount (libguestfs-tools)"
[[ -r $QCOW ]] || die "unreadable qcow: $QCOW"

MNT=$(mktemp -d)
cleanup() { guestunmount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; }
trap cleanup EXIT

guestmount -a "$QCOW" -m /dev/sda2 "$MNT" 2>/dev/null || \
  guestmount -a "$QCOW" -m /dev/mapper/cryptroot "$MNT" 2>/dev/null || \
  die "could not mount qcow (try after LUKS first-boot or use single partition layout)"

[[ -d $MNT/var/log/installer ]] || die "no /var/log/installer in guest"
rm -rf "$OUT"
cp -a "$MNT/var/log/installer" "$OUT"
printf 'collect-install-logs: copied to %s\n' "$OUT"
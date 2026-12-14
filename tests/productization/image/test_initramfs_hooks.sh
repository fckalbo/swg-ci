#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
INITRAMFS_DIR="$REPO_ROOT/packaging/host/initramfs"

die() { printf 'test_initramfs_hooks: %s\n' "$*" >&2; exit 1; }

shopt -s nullglob
hooks=( "$INITRAMFS_DIR"/* )
[[ ${#hooks[@]} -gt 0 ]] || die "no files under packaging/host/initramfs"

for f in "${hooks[@]}"; do
  [[ -f $f ]] || continue
  case $f in
    *.txt) continue ;;
  esac
  [[ -x $f || $f == */clevis-premount ]] || continue
  sh -n "$f" || die "sh -n failed: $f"
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -S warning -s sh "$f" || die "shellcheck failed: $f"
  fi
  if [[ $f == */clevis-premount ]]; then
    grep -q 'copy_file.*|| true' "$f" || die "clevis-premount must tolerate duplicate copy_file (|| true)"
    grep -q '^exit 0' "$f" || die "clevis-premount must end with exit 0"
    tail -c1 "$f" | od -An -t x1 | grep -q ' 0a' || die "clevis-premount must end with a newline"
  fi
done

printf 'test_initramfs_hooks: OK\n'
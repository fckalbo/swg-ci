#!/usr/bin/env bash
# Copy FinalTests pack to the KVM lab Samba share (appliance or hypervisor host).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="${ROOT}/lab-share/FinalTests"

SHARE_HOST="${SWG_LAB_SHARE_HOST:-192.168.122.78}"
SHARE_USER="${SWG_LAB_SHARE_USER:-swg}"
REMOTE_DIR="${SWG_LAB_SHARE_REMOTE:-/home/swg/swg-lab-share/FinalTests}"

# Hypervisor-hosted share fallback
LOCAL_SHARE="${SWG_LAB_SHARE_LOCAL:-/var/lib/swg-lab/share/FinalTests}"

if [[ ! -d "$SRC" ]]; then
  echo "ERROR: missing $SRC — run from repo with lab-share/FinalTests" >&2
  exit 1
fi

copy_local() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  rm -rf "$dest"
  cp -a "$SRC" "$dest"
  echo "OK: copied to $dest"
}

if [[ "${1:-}" == "--local" ]]; then
  copy_local "$LOCAL_SHARE"
  exit 0
fi

if ping -c1 -W2 "$SHARE_HOST" >/dev/null 2>&1; then
  if ssh -o ConnectTimeout=8 -o BatchMode=yes "${SHARE_USER}@${SHARE_HOST}" "mkdir -p $(dirname "$REMOTE_DIR")" 2>/dev/null; then
    rsync -av --delete "$SRC/" "${SHARE_USER}@${SHARE_HOST}:${REMOTE_DIR}/"
    echo "OK: published to ${SHARE_HOST}:${REMOTE_DIR}"
    echo "WinVM01: net use S: \\\\${SHARE_HOST}\\swg-lab  then  S:\\FinalTests"
    exit 0
  fi
fi

echo "WARN: appliance ${SHARE_HOST} unreachable — copying to local fallback only." >&2
if [[ -w "$(dirname "$LOCAL_SHARE")" ]] || [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  copy_local "$LOCAL_SHARE"
else
  echo "Copy manually: cp -a $SRC /path/to/swg-lab-share/" >&2
  exit 1
fi

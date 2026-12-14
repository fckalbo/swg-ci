#!/usr/bin/env bash
# Download evaluation ISOs for the Amastan AD + Win11 lab. Do not commit ISOs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ISO_DIR="${AMASTAN_ISO_DIR:-$ROOT/iso}"
mkdir -p "$ISO_DIR"

fetch() {
  local dest="$1" url="$2"
  if [[ -s "$dest" ]]; then
    echo "OK: already have $(basename "$dest") ($(du -h "$dest" | awk '{print $1}'))"
    return 0
  fi
  echo "==> $(basename "$dest")"
  curl -L --fail --retry 5 --retry-delay 5 --continue-at - -o "${dest}.part" "$url"
  mv "${dest}.part" "$dest"
  echo "OK: $(basename "$dest") ($(du -h "$dest" | awk '{print $1}'))"
}

# Server 2019 full ISO is supplied from LabDocs (see create-amastan-lab-vms.sh).
# Optional 2022 eval if you still want it:
if [[ "${FETCH_SERVER_2022:-0}" == "1" ]]; then
  fetch "$ISO_DIR/SERVER_EVAL_x64FRE_en-us.iso" \
    "https://software-static.download.prss.microsoft.com/sg/download/888969d5-f34g-4e03-ac9d-1f9786c66749/SERVER_EVAL_x64FRE_en-us.iso"
fi

fetch "$ISO_DIR/Win11_Enterprise_LTSC_Eval_en-us.iso" \
  "https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26100.1742.240906-0331.ge_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso"

# Slim virtio drivers (optional; VMs use SATA + e1000e for unattended setup).
if [[ ! -s "$ISO_DIR/virtio-win.iso" ]]; then
  fetch "$ISO_DIR/virtio-win.iso" \
    "https://github.com/qemus/virtiso/releases/download/v0.1.271-1/virtio-win-0.1.271.iso" \
    || echo "WARN: virtio-win optional; continuing"
fi

echo "ISOs in $ISO_DIR"
ls -lh "$ISO_DIR"

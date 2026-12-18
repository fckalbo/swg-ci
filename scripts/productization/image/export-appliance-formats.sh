#!/usr/bin/env bash
# W4-HW-b: convert a built Amastan qcow2 into raw, VHDX (Hyper-V Gen 2 disk) and
# OVA (VMware OVF + VMDK). Always writes .sha256 sidecars. When
# IMAGE_RELEASE_SIGNING_KEY is set, signs each artifact with the W4-S hook
# (scripts/release/sign-release-blob.sh). Never builds a customer image itself.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
OVF_TMPL="$REPO_ROOT/packaging/image/templates/vmware/amastan.ovf.tmpl"
SIGN="$REPO_ROOT/scripts/release/sign-release-blob.sh"

QCOW2=""
OUTDIR=""
NAME=""

die() { printf 'export-appliance-formats: %s\n' "$*" >&2; exit 1; }
log() { printf 'export-appliance-formats: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: export-appliance-formats.sh --qcow2 PATH --outdir DIR --name BASENAME

Converts PATH (qcow2) into:
  DIR/BASENAME.raw
  DIR/BASENAME.vhdx
  DIR/BASENAME.ova   (OVF + streamOptimized VMDK)

Each file gets a .sha256 sidecar. If IMAGE_RELEASE_SIGNING_KEY is set, each
artifact is also signed with scripts/release/sign-release-blob.sh → .sig.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --qcow2) shift; QCOW2=${1:?}; shift ;;
    --outdir) shift; OUTDIR=${1:?}; shift ;;
    --name) shift; NAME=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $QCOW2 && -n $OUTDIR && -n $NAME ]] || die "--qcow2, --outdir and --name are required"
[[ -f $QCOW2 ]] || die "qcow2 not found: $QCOW2"
[[ -f $OVF_TMPL ]] || die "missing OVF template: $OVF_TMPL"
command -v qemu-img >/dev/null 2>&1 || die "qemu-img required (install qemu-utils)"

mkdir -p "$OUTDIR"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

raw="$OUTDIR/${NAME}.raw"
vhdx="$OUTDIR/${NAME}.vhdx"
ova="$OUTDIR/${NAME}.ova"
vmdk="$work/${NAME}-disk1.vmdk"
ovf="$work/${NAME}.ovf"
mf="$work/${NAME}.mf"

log "convert qcow2 → raw"
qemu-img convert -p -f qcow2 -O raw "$QCOW2" "$raw"
log "convert qcow2 → vhdx"
qemu-img convert -p -f qcow2 -O vhdx "$QCOW2" "$vhdx"
log "convert qcow2 → vmdk (streamOptimized)"
qemu-img convert -p -f qcow2 -O vmdk -o subformat=streamOptimized "$QCOW2" "$vmdk"
# qemu-img pads the stream with zeros after its end-of-stream marker; ovftool hashes only up to the marker,
# so a manifest over the padded file never matches and VMware refuses the OVA (proof36, W4-HW-c). Trim the
# padding (refused unless it is all zero), then check the disk again before the manifest is written.
python3 "$REPO_ROOT/scripts/productization/image/vmdk-trim-to-eos.py" "$vmdk" || die "cannot trim the VMDK to its end-of-stream marker"
qemu-img check -f vmdk "$vmdk" >/dev/null || die "VMDK fails qemu-img check after the trim"

# Virtual size (bytes) for the OVF capacity field.
capacity=$(qemu-img info -f vmdk --output=json "$vmdk" | python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual-size"])')
[[ -n $capacity && $capacity -gt 0 ]] || die "cannot read VMDK virtual-size"
disk_bytes=$(stat -c%s "$vmdk" 2>/dev/null || stat -f%z "$vmdk")

# Populate OVF template (UEFI, vmxnet3, pvscsi, fixed memory — no balloon).
export AMASTAN_OVF_NAME="$NAME"
export AMASTAN_OVF_DISK_CAPACITY="$capacity"
export AMASTAN_OVF_DISK_POPULATED="$disk_bytes"
export AMASTAN_OVF_DISK_FILE="${NAME}-disk1.vmdk"
# Default appliance memory guidance: 16384 MiB reserved (= allocated; no balloon).
export AMASTAN_OVF_MEMORY_MB="${AMASTAN_OVF_MEMORY_MB:-16384}"
export AMASTAN_OVF_CPUS="${AMASTAN_OVF_CPUS:-4}"

python3 - "$OVF_TMPL" "$ovf" <<'PY'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
repl = {
    "@NAME@": os.environ["AMASTAN_OVF_NAME"],
    "@DISK_CAPACITY@": os.environ["AMASTAN_OVF_DISK_CAPACITY"],
    "@DISK_POPULATED@": os.environ["AMASTAN_OVF_DISK_POPULATED"],
    "@DISK_FILE@": os.environ["AMASTAN_OVF_DISK_FILE"],
    "@MEMORY_MB@": os.environ["AMASTAN_OVF_MEMORY_MB"],
    "@CPUS@": os.environ["AMASTAN_OVF_CPUS"],
}
for k, v in repl.items():
    text = text.replace(k, v)
if "@" in text and any(tok in text for tok in ("@NAME@", "@DISK_", "@MEMORY_", "@CPUS@")):
    sys.exit("OVF template still has unsubstituted placeholders")
open(dst, "w", encoding="utf-8").write(text)
PY

# Manifest with SHA-256 of OVF + VMDK (VMware .mf convention).
{
  printf 'SHA256(%s)= %s\n' "$(basename "$ovf")" "$(sha256sum "$ovf" | awk '{print $1}')"
  printf 'SHA256(%s)= %s\n' "$(basename "$vmdk")" "$(sha256sum "$vmdk" | awk '{print $1}')"
} >"$mf"

log "pack OVA"
# POSIX ustar; member order: ovf, mf, vmdk (common VMware expectation: ovf first).
tar -C "$work" -cf "$ova" "$(basename "$ovf")" "$(basename "$mf")" "$(basename "$vmdk")"

write_sha256() {
  local f=$1
  local base dir
  base=$(basename "$f")
  dir=$(dirname "$f")
  (cd "$dir" && sha256sum "$base" >"${base}.sha256")
}

sign_one() {
  local f=$1
  local key=${IMAGE_RELEASE_SIGNING_KEY:-}
  [[ -n $key ]] || return 0
  [[ -x $SIGN ]] || die "IMAGE_RELEASE_SIGNING_KEY set but missing $SIGN"
  [[ -f $key ]] || die "IMAGE_RELEASE_SIGNING_KEY not a file: $key"
  command -v cosign >/dev/null 2>&1 || die "cosign required to sign release blobs"
  "$SIGN" --key "$key" --artifact "$f" --signature "${f}.sig"
}

for art in "$raw" "$vhdx" "$ova"; do
  write_sha256 "$art"
  sign_one "$art"
done

log "OK: $raw $vhdx $ova"

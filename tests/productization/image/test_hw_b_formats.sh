#!/usr/bin/env bash
# W4-HW-b: qcow2 → raw / VHDX / OVA export, .sha256 sidecars, W4-S signing hook,
# OVF (UEFI + vmxnet3 + pvscsi, no balloon), Hyper-V Gen2 no-dynamic-memory template.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_hw_b_formats
EXPORT="$REPO_ROOT/scripts/productization/image/export-appliance-formats.sh"
OVF_TMPL="$REPO_ROOT/packaging/image/templates/vmware/amastan.ovf.tmpl"
HV_PS1="$REPO_ROOT/packaging/image/templates/hyperv/New-AmastanVM.ps1"
BUILD_QCOW="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
SIGN="$REPO_ROOT/scripts/release/sign-release-blob.sh"
VERIFY="$REPO_ROOT/scripts/release/verify-release-signature.sh"

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -x $EXPORT ]] || die "missing executable $EXPORT"
[[ -f $OVF_TMPL ]] || die "missing OVF template $OVF_TMPL"
[[ -f $HV_PS1 ]] || die "missing Hyper-V template $HV_PS1"
[[ -x $BUILD_QCOW ]] || die "missing $BUILD_QCOW"
command -v qemu-img >/dev/null 2>&1 || die "qemu-img required (qemu-utils)"

# OVF must declare UEFI firmware, vmxnet3 NIC, pvscsi SCSI, and must not enable ballooning.
ovf=$(cat "$OVF_TMPL")
printf '%s\n' "$ovf" | grep -qiE 'efi|uefi' || die "OVF must set UEFI firmware"
# OVF schema order in VirtualHardwareSection: System, Item*, then extension elements (vmw:Config).
# An extension before an Item makes VMware's ovftool refuse the whole package (proof35, W4-HW-c).
printf '%s\n' "$ovf" | python3 -c '
import sys, xml.etree.ElementTree as ET
OVF = "{http://schemas.dmtf.org/ovf/envelope/1}"
root = ET.fromstring(sys.stdin.read())
vhs = root.find(".//" + OVF + "VirtualHardwareSection")
kids = [c.tag for c in vhs]
names = [t.split("}")[-1] for t in kids]
assert names[0] == "Info" and names[1] == "System", names[:2]
items = [i for i, t in enumerate(kids) if t == OVF + "Item"]
other = [i for i, t in enumerate(kids) if not t.startswith(OVF)]
assert items, "no Item"
assert not other or min(other) > max(items), ("extension element before an Item", names)
' || die "OVF VirtualHardwareSection must list every Item before the vmw:Config extensions"
printf '%s\n' "$ovf" | grep -q 'vmxnet3' || die "OVF must use vmxnet3"
# VMware's own name for the paravirtual SCSI controller (ResourceType 6) is VirtualSCSI (ESXi exports, govmomi).
printf '%s\n' "$ovf" | grep -qE '<rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType>' \
  || die "OVF SCSI controller must be VMware paravirtual: ResourceSubType VirtualSCSI"
printf '%s\n' "$ovf" | grep -q 'vmware\.scsi\.pvscsi' \
  && die "OVF must not use vmware.scsi.pvscsi (not a VMware ResourceSubType)"
printf '%s\n' "$ovf" | grep -q 'VirtualSCSIController' \
  && die "OVF must not use VirtualSCSIController ResourceSubType (use VirtualSCSI)"
printf '%s\n' "$ovf" | grep -q 'virtualSCSIControllerType' \
  && die "OVF must not use virtualSCSIControllerType vmw:Config (set ResourceSubType to VirtualSCSI)"
printf '%s\n' "$ovf" | grep -qE '<rasd:ResourceSubType>lsilogic</rasd:ResourceSubType>' \
  && die "OVF must not use lsilogic SCSI (use pvscsi for RHEL-compatible imports)"
# Balloon / dynamic memory guidance must be absent or explicitly disabled.
if printf '%s\n' "$ovf" | grep -qiE 'balloon|vmmemctl|VirtualMemoryBalloon'; then
  die "OVF must not include a memory balloon device"
fi
if printf '%s\n' "$ovf" | grep -qiE 'dynamic.?memory|MemoryReservation.*0[^0-9]'; then
  # Allow only explicit disable language, not enabling dynamic memory.
  printf '%s\n' "$ovf" | grep -qiE 'dynamic.?memory.*(false|disabled|off)|no.?balloon' \
    || die "OVF must not guide operators toward dynamic/balloon memory"
fi
pass "OVF declares UEFI + vmxnet3 + pvscsi without balloon device"

# Hyper-V Gen2 template: Dynamic Memory off, Gen 2.
grep -qiE 'Generation\s*=\s*2|Gen(eration)?\s*2' "$HV_PS1" || die "Hyper-V template must create Gen 2"
grep -qiE 'DynamicMemoryEnabled\s*=\s*\$false|DynamicMemory.*off|DisableDynamicMemory' "$HV_PS1" \
  || die "Hyper-V template must disable Dynamic Memory (no ballooning)"
pass "Hyper-V template is Gen 2 with Dynamic Memory off"

# build-qcow2 must invoke the exporter after a successful edition build (not only mention it).
grep -q 'export-appliance-formats' "$BUILD_QCOW" \
  || die "build-qcow2.sh must call export-appliance-formats.sh after qcow2"
grep -q 'OVA/VHDX: planned' "$BUILD_QCOW" && die "build-qcow2.sh still says OVA/VHDX planned (slice 2.6)"
pass "build-qcow2 wires format export"

# Under the CI stub override (empty AMASTAN_RELEASE_SIGNING), sign-release-blob only accepts a throwaway key
# minted inside AMASTAN_RELEASE_SIGNING_STUB_DIR (W4-S); otherwise a private temp dir.
if [[ -n ${AMASTAN_RELEASE_SIGNING_STUB_DIR:-} ]]; then
  [[ -d $AMASTAN_RELEASE_SIGNING_STUB_DIR ]] || die "AMASTAN_RELEASE_SIGNING_STUB_DIR is not a directory"
  tmpdir=$(mktemp -d -p "$AMASTAN_RELEASE_SIGNING_STUB_DIR")
else
  tmpdir=$(mktemp -d)
fi
trap 'rm -rf "$tmpdir"' EXIT

# Tiny synthetic qcow2 (no full appliance image), with data in it so the VMDK stream has grains.
python3 - "$tmpdir/seed.raw" <<'PY2'
import os, sys
with open(sys.argv[1], "wb") as f:
    f.truncate(64 << 20)
    for off in (0, 5 << 20, 33 << 20, (64 << 20) - (1 << 20)):
        f.seek(off)
        f.write(os.urandom(256 << 10))
PY2
qemu-img convert -f raw -O qcow2 "$tmpdir/seed.raw" "$tmpdir/amastan-lite-test.qcow2" >/dev/null
rm -f "$tmpdir/seed.raw"
[[ -f $tmpdir/amastan-lite-test.qcow2 ]] || die "qemu-img create failed"

"$EXPORT" --qcow2 "$tmpdir/amastan-lite-test.qcow2" --outdir "$tmpdir/out" \
  --name amastan-lite-test || die "export-appliance-formats failed"

raw="$tmpdir/out/amastan-lite-test.raw"
vhdx="$tmpdir/out/amastan-lite-test.vhdx"
ova="$tmpdir/out/amastan-lite-test.ova"
[[ -f $raw ]] || die "missing raw output $raw"
[[ -f $vhdx ]] || die "missing vhdx output $vhdx"
[[ -f $ova ]] || die "missing ova output $ova"
[[ -f $raw.sha256 ]] || die "missing $raw.sha256"
[[ -f $vhdx.sha256 ]] || die "missing $vhdx.sha256"
[[ -f $ova.sha256 ]] || die "missing $ova.sha256"
# qcow2 also gets a sha256 next to exports when edition builds produce one; exporter may hash input too.
pass "raw + vhdx + ova + .sha256 sidecars written"

# SHA-256 files must match the blobs.
(cd "$tmpdir/out" && sha256sum -c amastan-lite-test.raw.sha256 >/dev/null) \
  || die "raw.sha256 does not verify"
(cd "$tmpdir/out" && sha256sum -c amastan-lite-test.vhdx.sha256 >/dev/null) \
  || die "vhdx.sha256 does not verify"
(cd "$tmpdir/out" && sha256sum -c amastan-lite-test.ova.sha256 >/dev/null) \
  || die "ova.sha256 does not verify"
pass ".sha256 sidecars verify"

# OVA is a tar containing .ovf + disk; OVF inside must keep UEFI/vmxnet3/pvscsi.
tar -tf "$ova" | grep -qE '\.ovf$' || die "OVA must contain an .ovf"
ovf_member=$(tar -tf "$ova" | grep -E '\.ovf$' | head -1)
tar -xOf "$ova" "$ovf_member" | grep -q 'vmxnet3' || die "OVA-embedded OVF missing vmxnet3"
tar -xOf "$ova" "$ovf_member" | grep -qiE 'efi|uefi' || die "OVA-embedded OVF missing UEFI"
tar -xOf "$ova" "$ovf_member" | grep -qE '<rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType>' \
  || die "OVA-embedded OVF missing paravirtual SCSI (VirtualSCSI)"
pass "OVA embeds OVF with UEFI/vmxnet3/pvscsi"

# Format probes.
qemu-img info -f raw "$raw" >/dev/null || die "raw not readable by qemu-img"
qemu-img info -f vhdx "$vhdx" >/dev/null || die "vhdx not readable by qemu-img"
pass "qemu-img accepts raw and vhdx"

# proof36 W4-HW-c: VMware's ovftool hashes the streamOptimized VMDK only up to its end-of-stream marker, so the
# VMDK in the OVA must end exactly there (qemu-img pads it with zeros), the manifest digest must be the file's,
# and the trim must lose no data.
TRIM="$REPO_ROOT/scripts/productization/image/vmdk-trim-to-eos.py"
mkdir -p "$tmpdir/x"
tar -C "$tmpdir/x" -xf "$ova"
vmdk=$(ls "$tmpdir"/x/*-disk1.vmdk)
[[ $(python3 "$TRIM" --check "$vmdk") == 0 ]] || die "VMDK in the OVA has bytes after its end-of-stream marker"
mf_digest=$(sed -n "s/^SHA256($(basename "$vmdk"))= //p" "$tmpdir"/x/*.mf)
[[ $mf_digest == "$(sha256sum "$vmdk" | awk '{print $1}')" ]] || die "manifest digest is not the VMDK's"
qemu-img check -f vmdk "$vmdk" >/dev/null || die "VMDK fails qemu-img check"
qemu-img compare -q -f raw -F vmdk "$raw" "$vmdk" || die "VMDK content differs from the raw image"
pass "OVA VMDK ends at its end-of-stream marker; manifest digest matches; content equals raw"
cp "$vmdk" "$tmpdir/bad.vmdk"
printf '\001' >>"$tmpdir/bad.vmdk"
before=$(sha256sum "$tmpdir/bad.vmdk")
if python3 "$TRIM" "$tmpdir/bad.vmdk" >/dev/null 2>&1; then die "trim accepted a non-zero byte after the marker"; fi
[[ $(sha256sum "$tmpdir/bad.vmdk") == "$before" ]] || die "a refused trim changed the file"
pass "trim refuses non-zero bytes after the marker and leaves the file unchanged"
cp "$vmdk" "$tmpdir/pad.vmdk"
head -c 64512 /dev/zero >>"$tmpdir/pad.vmdk"   # what qemu-img left after the marker on the proof36 image
[[ $(python3 "$TRIM" --check "$tmpdir/pad.vmdk") -gt 0 ]] || die "--check does not see the zero padding"
python3 "$TRIM" "$tmpdir/pad.vmdk" >/dev/null || die "trim refused zero padding"
[[ $(python3 "$TRIM" --check "$tmpdir/pad.vmdk") == 0 ]] || die "padding left after the trim"
qemu-img compare -q -f vmdk -F vmdk "$vmdk" "$tmpdir/pad.vmdk" || die "trim changed the disk content"
pass "zero padding after the end-of-stream marker is trimmed without changing the disk"

# Signing hook (same as W4-S): when IMAGE_RELEASE_SIGNING_KEY is set, each artifact gets a .sig.
command -v cosign >/dev/null 2>&1 || die "cosign required to exercise the signing hook"
[[ -x $SIGN && -x $VERIFY ]] || die "W4-S sign/verify scripts must exist"
export COSIGN_PASSWORD=w4hwb-test-only
cosign generate-key-pair --output-key-prefix "$tmpdir/stub" >/dev/null
[[ -f $tmpdir/stub.key ]] || die "cosign generate-key-pair failed"

rm -rf "$tmpdir/out"
IMAGE_RELEASE_SIGNING_KEY="$tmpdir/stub.key" \
  "$EXPORT" --qcow2 "$tmpdir/amastan-lite-test.qcow2" --outdir "$tmpdir/out" \
  --name amastan-lite-test || die "export with signing key failed"

for art in amastan-lite-test.raw amastan-lite-test.vhdx amastan-lite-test.ova; do
  [[ -f $tmpdir/out/$art.sig ]] || die "missing signature for $art (signing hook)"
  "$VERIFY" --key "$tmpdir/stub.pub" --artifact "$tmpdir/out/$art" \
    --signature "$tmpdir/out/$art.sig" || die "verify failed for $art"
done
pass "IMAGE_RELEASE_SIGNING_KEY signs raw/vhdx/ova via sign-release-blob"

# Without the key, no .sig files (never soft-sign).
rm -rf "$tmpdir/out2"
env -u IMAGE_RELEASE_SIGNING_KEY \
  "$EXPORT" --qcow2 "$tmpdir/amastan-lite-test.qcow2" --outdir "$tmpdir/out2" \
  --name amastan-lite-test || die "export without signing key failed"
shopt -s nullglob
sigs=("$tmpdir/out2"/*.sig)
shopt -u nullglob
[[ ${#sigs[@]} -eq 0 ]] || die "export must not write .sig without IMAGE_RELEASE_SIGNING_KEY"
pass "no signatures without IMAGE_RELEASE_SIGNING_KEY"

printf '%s: OK\n' "$ME"

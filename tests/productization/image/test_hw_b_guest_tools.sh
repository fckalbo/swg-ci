#!/usr/bin/env bash
# W4-HW-b: qemu-guest-agent / open-vm-tools / Ubuntu Hyper-V daemons (linux-cloud-tools) installed; each
# starts only on its own hypervisor (systemd ConditionVirtualization drop-ins).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_hw_b_guest_tools
FILES="$REPO_ROOT/packaging/image/files"
PKG_SET="$REPO_ROOT/packaging/image/package-set.txt"
INSTALL="$REPO_ROOT/packaging/image/scripts/01-install-amastan-host.sh"
PLATFORM="$REPO_ROOT/packaging/image/scripts/05-platform-support.sh"
PKR="$REPO_ROOT/packaging/image/packer.pkr.hcl"

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -f $PKG_SET ]] || die "missing $PKG_SET"
for pkg in qemu-guest-agent open-vm-tools linux-cloud-tools-common; do
  grep -qx "$pkg" "$PKG_SET" || die "package-set.txt must list $pkg"
done
# hyperv-daemons is the Fedora/RHEL package name; Ubuntu 24.04 has none (a real image build failed on it).
grep -qx 'hyperv-daemons' "$PKG_SET" && die "package-set.txt lists hyperv-daemons (not an Ubuntu package)"
pass "package-set lists guest tools"

# Prefer a dedicated platform provisioner; fall back to 01-install if that is where it lands.
prov=""
if [[ -f $PLATFORM ]]; then
  prov=$PLATFORM
elif grep -qE 'qemu-guest-agent|open-vm-tools|linux-cloud-tools' "$INSTALL"; then
  prov=$INSTALL
else
  die "missing guest-tools install in 05-platform-support.sh or 01-install-amastan-host.sh"
fi
grep -q 'qemu-guest-agent' "$prov" || die "$prov must install qemu-guest-agent"
grep -q 'open-vm-tools' "$prov" || die "$prov must install open-vm-tools"
grep -E '^[[:space:]]*amastan_apt_get install' "$prov" | grep -q 'hyperv-daemons' \
  && die "$prov installs hyperv-daemons (not an Ubuntu package)"
grep -q 'linux-cloud-tools-common' "$prov" || die "$prov must install linux-cloud-tools-common (Hyper-V units)"
# shellcheck disable=SC2016  # literal source text
grep -qF '"linux-cloud-tools-$KVER"' "$prov" || die "$prov must install linux-cloud-tools for the running kernel"
grep -q "install ok installed" "$prov" || die "$prov must verify the guest-tool packages are installed"
grep -qE 'systemctl enable qemu-guest-agent\.service' "$prov" \
  || die "$prov must enable qemu-guest-agent.service"
if grep 'systemctl enable' "$prov" | grep -q '|| true'; then
  die "$prov must not swallow systemctl enable failures (no || true)"
fi
pass "provision script installs the three guest-tool packages"

# Drop-ins must pin each family to its virtualization id (inert elsewhere).
QGA="$FILES/systemd/qemu-guest-agent.service.d/amastan-virt.conf"
OVT="$FILES/systemd/open-vm-tools.service.d/amastan-virt.conf"
VGA="$FILES/systemd/vgauth.service.d/amastan-virt.conf"
HVF="$FILES/systemd/hv-fcopy-daemon.service.d/amastan-virt.conf"
HVK="$FILES/systemd/hv-kvp-daemon.service.d/amastan-virt.conf"
HVV="$FILES/systemd/hv-vss-daemon.service.d/amastan-virt.conf"

[[ -f $QGA ]] || die "missing $QGA"
[[ -f $OVT ]] || die "missing $OVT"
[[ -f $VGA ]] || die "missing $VGA"
grep -qx 'ConditionVirtualization=vmware' "$VGA" || die "vgauth drop-in must ConditionVirtualization=vmware"
grep -q 'vgauth.service.d/amastan-virt.conf' "$prov" || die "$prov must install the vgauth drop-in"
[[ -f $HVF ]] || die "missing $HVF"
[[ -f $HVK ]] || die "missing $HVK"
[[ -f $HVV ]] || die "missing $HVV"

grep -qE 'ConditionVirtualization=(kvm|qemu)' "$QGA" \
  || die "qemu-guest-agent drop-in must ConditionVirtualization=kvm|qemu"
# Must not also match vmware/microsoft (would start on the wrong host).
grep -qiE 'ConditionVirtualization=.*(vmware|microsoft)' "$QGA" \
  && die "qemu-guest-agent must not start on vmware/microsoft"

grep -qE 'ConditionVirtualization=vmware' "$OVT" \
  || die "open-vm-tools drop-in must ConditionVirtualization=vmware"
grep -qiE 'ConditionVirtualization=.*(kvm|qemu|microsoft)' "$OVT" \
  && die "open-vm-tools must not start on kvm/qemu/microsoft"

for hv in "$HVF" "$HVK" "$HVV"; do
  grep -qE 'ConditionVirtualization=microsoft' "$hv" \
    || die "$(basename "$(dirname "$(dirname "$hv")")") must ConditionVirtualization=microsoft"
  grep -qiE 'ConditionVirtualization=.*(kvm|qemu|vmware)' "$hv" \
    && die "$hv must not start on kvm/qemu/vmware"
done
pass "guest-tool units are hypervisor-gated (inert elsewhere)"

# Provision path must install the drop-ins.
grep -q 'qemu-guest-agent.service.d' "$prov" \
  || die "$prov must install qemu-guest-agent.service.d drop-in"
grep -q 'open-vm-tools.service.d' "$prov" \
  || die "$prov must install open-vm-tools.service.d drop-in"
grep -qE 'hv-(fcopy|kvp|vss)-daemon.service.d' "$prov" \
  || die "$prov must install hyper-v daemon drop-ins"

# Packer must run the platform script when it is separate.
if [[ -f $PLATFORM ]]; then
  grep -q '05-platform-support.sh' "$PKR" \
    || die "packer.pkr.hcl must run 05-platform-support.sh"
  # Before 04-harden-os: its linux-* holds block linux-cloud-tools and its package gate must see guest tools.
  python3 - "$PKR" <<'PY2' || die "05-platform-support.sh must run before 04-harden-os.sh"
import sys
t = open(sys.argv[1]).read()
assert t.index("05-platform-support.sh") < t.index("04-harden-os.sh")
PY2
fi
pass "provision + packer wire guest-tool drop-ins"

# Inert-elsewhere proof: a tiny systemd-escape style checker shipped with the files.
CHECKER="$REPO_ROOT/packaging/image/scripts/check-guest-tools-virt.sh"
[[ -x $CHECKER ]] || die "missing executable $CHECKER (prove inert on wrong virt)"
# Simulate: on kvm, only qemu-guest-agent should be allowed to start.
out=$("$CHECKER" --virt kvm) || die "check-guest-tools-virt --virt kvm failed"
printf '%s\n' "$out" | grep -q 'qemu-guest-agent:start' || die "on kvm qemu-guest-agent should start"
printf '%s\n' "$out" | grep -q 'open-vm-tools:skip' || die "on kvm open-vm-tools should skip"
printf '%s\n' "$out" | grep -q 'hv-kvp-daemon:skip' || die "on kvm hv-kvp-daemon should skip"
out=$("$CHECKER" --virt vmware) || die "check-guest-tools-virt --virt vmware failed"
printf '%s\n' "$out" | grep -q 'open-vm-tools:start' || die "on vmware open-vm-tools should start"
printf '%s\n' "$out" | grep -q 'qemu-guest-agent:skip' || die "on vmware qemu-guest-agent should skip"
out=$("$CHECKER" --virt microsoft) || die "check-guest-tools-virt --virt microsoft failed"
printf '%s\n' "$out" | grep -q 'hv-kvp-daemon:start' || die "on microsoft hv-kvp-daemon should start"
printf '%s\n' "$out" | grep -q 'open-vm-tools:skip' || die "on microsoft open-vm-tools should skip"
out=$("$CHECKER" --virt none) || die "check-guest-tools-virt --virt none failed"
printf '%s\n' "$out" | grep -q ':start' && die "on bare metal (none) no guest tool should start"
pass "inert-elsewhere matrix (kvm/vmware/microsoft/none)"

printf '%s: OK\n' "$ME"

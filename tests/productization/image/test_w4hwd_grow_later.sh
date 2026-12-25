#!/usr/bin/env bash
# W4-HW-d: grow-later re-runs partition→LUKS→ext4 without reinstall; refuses when nothing to grow.
# Fakes only — never touches a real disk.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# W9-SEC1 R2: the step's test values (staging root, sysfs, keys, passphrase, PCRs) are test-gated:
# every run of the step is under the disposable-VM marker (the harness first: the test PATH's fakes
# are for the step, not for the harness).
MARK="$REPO_ROOT/tests/productization/with_disposable_marker.sh"
SCRIPT="$REPO_ROOT/packaging/image/files/amastan-grow-later"
ME=test_w4hwd_grow_later
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -x $SCRIPT ]] || die "missing executable $SCRIPT"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/grow-later.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/sys/class/block/vda3"
echo 3 >"$tmp/sys/class/block/vda3/partition"
mknod "$tmp/vda3" b 7 201 2>/dev/null || ln -s /dev/loop0 "$tmp/vda3"

stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"$tmp/bin/$1"; chmod +x "$tmp/bin/$1"; }
stub findmnt 'case "$*" in *SOURCE*) echo /dev/mapper/cryptroot;; *FSTYPE*) echo ext4;; esac'
stub lsblk 'case "$*" in
  "-no TYPE /dev/mapper/cryptroot") echo crypt;;
  "-no NAME /dev/mapper/cryptroot") echo cryptroot;;
  "-ndo PKNAME '"$tmp"'/vda3") echo vda;;
esac'
stub growpart 'echo "growpart $*" >>"'"$tmp"'/calls"; exit ${GROW_RC:-0}'
stub cryptsetup 'if [[ $1 == status ]]; then echo "  type:    LUKS2"; echo "  device:  '"$tmp"'/vda3"
  [[ -n ${CS_SIZE:-} ]] && echo "  offset:  ${CS_OFF:-32768} sectors" && echo "  size:    $CS_SIZE sectors"; exit 0; fi
key=""; [[ " $* " == *" --key-file - "* ]] && key=$(cat)
echo "cryptsetup $* ${key:+stdin=$key}" >>"'"$tmp"'/calls"; exit ${CS_RC:-0}'
stub resize2fs 'echo "resize2fs $*" >>"'"$tmp"'/calls"'
stub df 'echo Size; echo 200G'

run() { "$MARK" env PATH="$tmp/bin:$PATH" AMASTAN_SYSFS="$tmp/sys" AMASTAN_GROW_KEY_FILE="$tmp/key" bash "$SCRIPT"; }
echo k >"$tmp/key"

: >"$tmp/calls"
out=$(run) || die "grow-later failed: $out"
grep -qx 'growpart /dev/vda 3' "$tmp/calls" || die "growpart not called: $(cat "$tmp/calls")"
grep -q 'cryptsetup resize' "$tmp/calls" || die "LUKS resize missing: $(cat "$tmp/calls")"
grep -qx 'resize2fs /dev/mapper/cryptroot' "$tmp/calls" || die "resize2fs missing"
pass "grows partition, LUKS mapping and ext4"

: >"$tmp/calls"
out=$(GROW_RC=1 run) || die "NOCHANGE must exit 0, got fail: $out"
if echo "$out" | grep -qi 'nothing to grow\|already fills\|no free space'; then
  pass "refuses cleanly when nothing to grow"
else
  # Script may still resize2fs after NOCHANGE; require an explicit nothing-to-grow message.
  die "expected a plain nothing-to-grow message, got: $out"
fi

# proof35 W4X-GROW: the drill's growpart grew the partition, then the LUKS resize had no key (the
# bootstrap key is gone after enrolment) and the script stopped; a later run hit NOCHANGE and exited
# before LVM and the filesystem. A re-run must finish; the key comes from the clevis TPM binding.
echo 338687967 >"$tmp/sys/class/block/vda3/size"
stub clevis 'case "$1 $2" in
  "luks list") [[ -n ${CLEVIS_OK:-} ]] && echo "1: tpm2 '"'"'{\"pcr_ids\":\"7\"}'"'"'"; exit 0;;
  "luks pass") [[ -n ${CLEVIS_OK:-} ]] && { printf tpm-released-key; exit 0; }; exit 1;;
esac; exit 1'
run_nokey() { "$MARK" env PATH="$tmp/bin:$PATH" AMASTAN_SYSFS="$tmp/sys" AMASTAN_BOOTSTRAP_KEY_STAGED="$tmp/no-bootstrap.key" bash "$SCRIPT"; }

: >"$tmp/calls"
out=$(GROW_RC=1 CS_SIZE=338655199 CS_OFF=32768 run_nokey) || die "volume already full must finish without a key: $out"
grep -q 'cryptsetup resize' "$tmp/calls" && die "no LUKS resize when the volume already spans the partition: $(cat "$tmp/calls")"
grep -qx 'resize2fs /dev/mapper/cryptroot' "$tmp/calls" || die "filesystem not grown on a re-run: $(cat "$tmp/calls")"
echo "$out" | grep -q 'already spans' || die "expected 'already spans', got: $out"
pass "re-run after a reboot: no key needed, filesystem still grown"

: >"$tmp/calls"
out=$(GROW_RC=1 CS_SIZE=200000000 CS_OFF=32768 CLEVIS_OK=1 run_nokey) || die "clevis key resize failed: $out"
grep -q 'cryptsetup resize cryptroot --key-file - stdin=tpm-released-key' "$tmp/calls" || die "LUKS resize did not use the clevis key: $(cat "$tmp/calls")"
grep -qx 'resize2fs /dev/mapper/cryptroot' "$tmp/calls" || die "filesystem not grown after the clevis resize"
pass "interrupted run finished online with the TPM-bound (clevis) key"

: >"$tmp/calls"
if out=$(GROW_RC=1 CS_SIZE=200000000 CS_OFF=32768 run_nokey); then die "no key at all must fail, got: $out"; fi
echo "$out" | grep -q 'Reboot the appliance, then run Use new disk space again' || die "expected the reboot advice, got: $out"
grep -q 'resize2fs' "$tmp/calls" && die "filesystem must not be touched when the LUKS resize could not run"
pass "no key: says to reboot and run it again, touches nothing else"

# LVM on LUKS (the appliance layout: the Docker volume vg0/docker on the encrypted PV). The last line is
# what the operator is shown, so it must say what happened (grok fx35-review P3).
stub pvdisplay 'exit 0'
stub pvresize 'echo "pvresize $*" >>"'"$tmp"'/calls"'
stub lvdisplay 'exit ${LV_RC:-0}'
stub vgs 'echo "  ${VG_FREE:-0}"'
stub lvextend 'echo "lvextend $*" >>"'"$tmp"'/calls"'

: >"$tmp/calls"
out=$(VG_FREE=1280 run) || die "LVM grow failed: $out"
grep -qx 'lvextend -l +100%FREE /dev/vg0/docker' "$tmp/calls" || die "lvextend missing: $(cat "$tmp/calls")"
grep -qx 'resize2fs /dev/mapper/vg0-docker' "$tmp/calls" || die "Docker volume filesystem not grown: $(cat "$tmp/calls")"
[[ $(tail -n1 <<<"$out") == *'LVM grown; free space applied to vg0/docker'* ]] || die "expected 'LVM grown' last, got: $out"
pass "LVM: free extents go to vg0/docker and its filesystem"

: >"$tmp/calls"
out=$(VG_FREE=0 run) || die "LVM with no free extents must finish: $out"
grep -q 'lvextend' "$tmp/calls" && die "lvextend must not run with no free extents: $(cat "$tmp/calls")"
grep -qx 'resize2fs /dev/mapper/vg0-docker' "$tmp/calls" || die "filesystem check missing: $(cat "$tmp/calls")"
[[ $(tail -n1 <<<"$out") == *'already uses all of it'* ]] || die "expected 'already uses all of it' last, got: $out"
grep -q 'LVM grown' <<<"$out" && die "must not claim 'LVM grown' when nothing was extended: $out"
pass "LVM: nothing to extend is said as such, not as grown"

: >"$tmp/calls"
if out=$(LV_RC=5 VG_FREE=1280 run); then die "a missing vg0/docker must fail, got: $out"; fi
grep -q 'volume vg0/docker not found' <<<"$out" || die "expected 'volume vg0/docker not found', got: $out"
grep -qE 'lvextend|resize2fs /dev/mapper/vg0-docker' "$tmp/calls" && die "nothing must be extended without the volume: $(cat "$tmp/calls")"
pass "LVM: a missing Docker volume fails instead of reporting success"

echo "$ME: OK"

#!/usr/bin/env bash
# amastan-grow-root (first boot): partition -> LUKS mapping -> ext4, never blocks boot.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# W9-SEC1 R2: the step's test values (staging root, sysfs, keys, passphrase, PCRs) are test-gated:
# every run of the step is under the disposable-VM marker (the harness first: the test PATH's fakes
# are for the step, not for the harness).
MARK="$REPO_ROOT/tests/productization/with_disposable_marker.sh"
SCRIPT="$REPO_ROOT/packaging/image/files/amastan-grow-root"
die() { printf 'test_amastan_grow_root: %s\n' "$*" >&2; exit 1; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/grow.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/sys/class/block/vda3"; echo 3 >"$tmp/sys/class/block/vda3/partition"
# A block-device stand-in for the backing partition ([[ -b ]] in the script).
mknod "$tmp/vda3" b 7 200 2>/dev/null || ln -s /dev/loop0 "$tmp/vda3"
stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"$tmp/bin/$1"; chmod +x "$tmp/bin/$1"; }
stub findmnt 'case "$*" in *SOURCE*) echo /dev/mapper/cryptroot;; *FSTYPE*) echo ext4;; esac'
stub lsblk 'case "$*" in
  "-no TYPE /dev/mapper/cryptroot") echo crypt;;
  "-no NAME /dev/mapper/cryptroot") echo cryptroot;;
  "-no PKNAME /dev/mapper/cryptroot") echo;;   # real lsblk: empty for dm devices
  # Real lsblk lists the crypt child too unless -d is given (rc12: disk resolved to vda3).
  "-no PKNAME '"$tmp"'/vda3") printf "vda3\nvda\n";;
  "-ndo PKNAME '"$tmp"'/vda3") echo vda;;
esac'
stub growpart 'echo "growpart $*" >>"'"$tmp"'/calls"; exit ${GROW_RC:-0}'
stub cryptsetup 'if [[ $1 == status ]]; then echo "  type:    LUKS2"; echo "  device:  '"$tmp"'/vda3"; exit 0; fi
echo "cryptsetup $*" >>"'"$tmp"'/calls"; exit ${CS_RC:-0}'
stub resize2fs 'echo "resize2fs $*" >>"'"$tmp"'/calls"'
stub df 'echo Size; echo 120G'
echo k >"$tmp/key"
run() { "$MARK" env PATH="$tmp/bin:$PATH" AMASTAN_SYSFS="$tmp/sys" AMASTAN_BOOTSTRAP_KEY_STAGED="$tmp/key" "$@" bash "$SCRIPT"; }

: >"$tmp/calls"; run >/dev/null || die "grow failed"
grep -qx 'growpart /dev/vda 3' "$tmp/calls" || die "growpart not called on /dev/vda 3: $(cat "$tmp/calls")"
grep -qx "cryptsetup resize cryptroot --key-file $tmp/key" "$tmp/calls" || die "LUKS mapping not resized with the staged key"
grep -qx 'resize2fs /dev/mapper/cryptroot' "$tmp/calls" || die "filesystem not resized on the mapping"
[[ $(sed -n 1p "$tmp/calls") == growpart* && $(sed -n 3p "$tmp/calls") == resize2fs* ]] || die "wrong order: $(paste -sd'|' "$tmp/calls")"
echo "PASS: partition, LUKS mapping and ext4 grown in order"

: >"$tmp/calls"; run GROW_RC=1 >/dev/null || die "NOCHANGE must not fail"
grep -q resize2fs "$tmp/calls" || die "resize2fs should still run after NOCHANGE"
echo "PASS: already-full disk is fine"

: >"$tmp/calls"; out=$(run CS_RC=1) || die "a cryptsetup failure must not block boot"
[[ $out == *"WARNING"* ]] || die "no warning on cryptsetup failure"
grep -q resize2fs "$tmp/calls" && die "resize2fs must not run after a failed LUKS resize"
echo "PASS: failure logs and exits 0"
echo "test_amastan_grow_root: OK"

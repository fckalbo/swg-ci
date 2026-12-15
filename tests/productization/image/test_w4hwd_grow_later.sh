#!/usr/bin/env bash
# W4-HW-d: grow-later re-runs partition→LUKS→ext4 without reinstall; refuses when nothing to grow.
# Fakes only — never touches a real disk.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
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
stub cryptsetup 'if [[ $1 == status ]]; then echo "  type:    LUKS2"; echo "  device:  '"$tmp"'/vda3"; exit 0; fi
echo "cryptsetup $*" >>"'"$tmp"'/calls"; exit ${CS_RC:-0}'
stub resize2fs 'echo "resize2fs $*" >>"'"$tmp"'/calls"'
stub df 'echo Size; echo 200G'

run() { env PATH="$tmp/bin:$PATH" AMASTAN_SYSFS="$tmp/sys" AMASTAN_GROW_KEY_FILE="$tmp/key" bash "$SCRIPT"; }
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

echo "$ME: OK"

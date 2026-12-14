#!/usr/bin/env bash
# build-qcow2 --print must pass packer validate when artifacts/ has logs/archive
# (Packer output is isolated under artifacts/qcow2/). Never touch repo artifacts/.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ARTIFACTS=$(mktemp -d)
COPY_BASE=$(mktemp -d)
SOURCE="$ARTIFACTS/amastan-source.tar.zst"
PACKER_LOG="$ARTIFACTS/packer.log"

die() { printf 'test_build_qcow2_print: %s\n' "$*" >&2; exit 1; }
trap 'rm -rf "$ARTIFACTS" "$COPY_BASE"' EXIT

command -v packer >/dev/null 2>&1 || {
  printf 'test_build_qcow2_print: skip (packer not installed)\n'
  exit 0
}
command -v zstd >/dev/null 2>&1 || die "zstd required for --print (creates source archive)"

# build-qcow2.sh generates the factory key next to the Packer http files of the tree it runs
# from (packaging/image/http/bootstrap-luks.key). Run from this checkout, the test left that key
# file behind in it. So the script runs from a temporary copy (a local clone of HEAD): the key
# is written there and goes away with it. It tests HEAD: commit before a change shows here.
REPO_KEY="$REPO_ROOT/packaging/image/http/bootstrap-luks.key"
key_before=absent
[[ -e $REPO_KEY ]] && key_before=present
git clone -q --depth 1 "file://$REPO_ROOT" "$COPY_BASE/repo" || die "cannot make a temporary copy of the checkout (git clone)"
COPY="$COPY_BASE/repo"
BUILD="$COPY/scripts/productization/image/build-qcow2.sh"
[[ ! -e $COPY/packaging/image/http/bootstrap-luks.key ]] || die "the temporary copy already has a bootstrap key"

run_print() {
  "$BUILD" --print --dev --artifacts-dir "$ARTIFACTS" 2>&1
}

# Case 1: clean temp artifacts dir
run_print >/dev/null
[[ -f $SOURCE ]] || die "case1: missing $SOURCE after --print"
[[ -s $PACKER_LOG ]] || die "case1: missing or empty $PACKER_LOG after --print"
[[ -d "$ARTIFACTS/qcow2" ]] && die "case1: packer output dir should not exist after validate-only --print"

# Case 2: pre-filled logs and a bogus tiny archive (must be rebuilt)
mkdir -p "$ARTIFACTS/images"
printf 'prior serial\n' >"$ARTIFACTS/serial.log"
printf 'prior packer\n' >"$PACKER_LOG"
printf 'bogus\n' >"$SOURCE"
printf '%s\n' "$(git -C "$COPY" rev-parse HEAD)" >"$ARTIFACTS/amastan-source.rev"
printf 'stray\n' >"$ARTIFACTS/notes.txt"

run_print >/dev/null
[[ -f $SOURCE ]] || die "case2: source archive missing after --print"
source_archive_size=$(stat -c%s "$SOURCE" 2>/dev/null || stat -f%z "$SOURCE")
[[ "$source_archive_size" -ge 1048576 ]] || die "case2: bogus small archive was not rebuilt (size=$source_archive_size)"
zstd -t "$SOURCE" >/dev/null
zstd -dc "$SOURCE" | tar -tf - scripts/productization/README.md >/dev/null || die "case2: archive missing expected paths"
[[ -s $PACKER_LOG ]] || die "case2: packer.log missing after --print"
grep -q 'packer log smoke' "$PACKER_LOG" || die "case2: packer.log missing smoke line from --print"
[[ -f "$ARTIFACTS/notes.txt" ]] || die "case2: stray artifacts/ files should survive --print"


# The key went to the copy (0600), and nothing was written in this checkout.
[[ -f $COPY/packaging/image/http/bootstrap-luks.key ]] || die "the build wrote no bootstrap key in the tree it ran from"
[[ $(stat -c %a "$COPY/packaging/image/http/bootstrap-luks.key") == 600 ]] || die "bootstrap key in the copy is not mode 0600"
if [[ $key_before == absent && -e $REPO_KEY ]]; then
  die "the test left packaging/image/http/bootstrap-luks.key in the checkout"
fi

printf 'test_build_qcow2_print: OK\n'

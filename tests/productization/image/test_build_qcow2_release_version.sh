#!/usr/bin/env bash
# W4-U installed release version on built images: the updater refuses every bundle when
# /etc/amastan/release.env has no parseable AMASTAN_RELEASE_VERSION (it only had the git ref before).
#  - build-qcow2.sh: --release-version, else --version when it has the release shape; release builds fail
#    without one; dev/print may go without; the value is staged in the payload;
#  - write-release-env-from-manifest.sh writes AMASTAN_RELEASE_VERSION when given, refuses a bad one;
#  - 03-preload-images.sh passes the payload value and fails a release build without it.
# Grammar = appliance-cli update.parseReleaseVersion (version_grammar_internal_test.go has the same table).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
WRITE_REL="$REPO_ROOT/scripts/release/write-release-env-from-manifest.sh"
PRELOAD="$REPO_ROOT/packaging/image/scripts/03-preload-images.sh"
die() { printf 'test_build_qcow2_release_version: %s\n' "$*" >&2; exit 1; }
fn() { sed -n "/^$1() {\$/,/^}\$/p" "$SRC"; }
okfn=$(sed -n '/^release_version_ok() {/p' "$SRC"); resolve=$(fn resolve_release_version); stage=$(fn stage_release_version)
[[ -n $okfn && -n $resolve && -n $stage ]] || die "build-qcow2.sh functions not found"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/release-version.XXXXXX"); trap 'rm -rf "$tmp"' EXIT

# Grammar table (keep in step with version_grammar_internal_test.go).
for v in r1.1.0 1.1.0 R2.0.1 1 1.2 r1.1.0+3 10.20.30+0; do
  bash -c "$okfn; release_version_ok '$v'" || die "must accept $v"
done
for v in r1.1.0-pc63e950c v1.0.7 1.1.0.4 1.1.0+x 1.1.0+ '' r 1..0 -1.0.0 'r1.1.0 ' '1.1.0;id'; do
  bash -c "$okfn; release_version_ok '$v'" && die "must refuse '$v'"
done

resolve() { # resolve VERSION RELEASE_VERSION DEV PRINT -> prints chosen or "none"
  bash -c "set -euo pipefail; die() { echo \"DIE \$*\" >&2; exit 1; }; log() { :; }
    VERSION='$1' RELEASE_VERSION='$2' DEV_BUILD=$3 PRINT_ONLY=$4
    $okfn
    $resolve
    resolve_release_version; echo \"\${RELEASE_VERSION:-none}\""
}
[[ $(resolve r1.1.0 "" 0 0) == r1.1.0 ]] || die "--version r1.1.0 is the release version"
[[ $(resolve r1.1.0-pc63e950c r1.1.0 0 0) == r1.1.0 ]] || die "--release-version wins"
resolve r1.1.0-pc63e950c "" 0 0 >/dev/null 2>&1 && die "a release build without a parseable version must fail"
resolve r1.1.0 v1.1.0 0 0 >/dev/null 2>&1 && die "a bad --release-version must fail"
[[ $(resolve r1.1.0-pc63e950c "" 1 0 2>/dev/null) == none ]] || die "--dev may go without"
[[ $(resolve dev "" 0 1 2>/dev/null) == none ]] || die "--print may go without"

mkdir -p "$tmp/p"; : >"$tmp/p/release-version"
bash -c "set -euo pipefail; log() { :; }; RELEASE_VERSION=r1.1.0; $stage; stage_release_version '$tmp/p'"
[[ $(cat "$tmp/p/release-version") == r1.1.0 && $(stat -c %a "$tmp/p/release-version") == 644 ]] || die "release version not staged 0644"
bash -c "set -euo pipefail; log() { :; }; RELEASE_VERSION=''; $stage; stage_release_version '$tmp/p'"
[[ ! -e $tmp/p/release-version ]] || die "no version: a stale staged file must be removed"

# release.env writer.
printf '{"git_ref": "abc123", "images": []}\n' >"$tmp/manifest.json"
: >"$tmp/no-goblin"
AMASTAN_RELEASE_VERSION=r1.1.0 bash "$WRITE_REL" "$tmp/manifest.json" "$tmp/r1.env" "$tmp/no-goblin" 2>/dev/null
grep -qx 'AMASTAN_RELEASE_VERSION=r1.1.0' "$tmp/r1.env" || die "release.env lacks AMASTAN_RELEASE_VERSION"
grep -qx 'AMASTAN_PRODUCT_IMAGE_TAG=abc123' "$tmp/r1.env" || die "release.env lost AMASTAN_PRODUCT_IMAGE_TAG"
AMASTAN_RELEASE_VERSION='' bash "$WRITE_REL" "$tmp/manifest.json" "$tmp/r2.env" "$tmp/no-goblin" 2>/dev/null
! grep -q AMASTAN_RELEASE_VERSION "$tmp/r2.env" || die "no version given: no AMASTAN_RELEASE_VERSION line"
if AMASTAN_RELEASE_VERSION='1.1.0
EVIL=1' bash "$WRITE_REL" "$tmp/manifest.json" "$tmp/r3.env" "$tmp/no-goblin" 2>/dev/null; then
  die "a version with a newline must be refused"
fi
[[ ! -e $tmp/r3.env ]] || die "a refused version must not write release.env"

# Guest preload step wiring.
grep -q 'REL_VER_FILE=/var/lib/amastan-build/amastan-payload/release-version' "$PRELOAD" || die "03-preload must read the payload version"
grep -q 'AMASTAN_RELEASE_VERSION=$REL_VER bash "$WRITE_REL"' "$PRELOAD" || die "03-preload must pass the version to the writer"
grep -q 'die "release version missing from the payload' "$PRELOAD" || die "03-preload must fail a release build without a version"
grep -q -- '--release-version) shift; RELEASE_VERSION=' "$SRC" || die "--release-version flag not parsed"
grep -q '^  stage_release_version "$payload"$' "$SRC" || die "stage_amastan_payload must stage the version"

echo "test_build_qcow2_release_version: OK"

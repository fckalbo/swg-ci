#!/usr/bin/env bash
# W8 LICENCE KID (CTO ruling): the image stage keeps only amastan-2026-2.pub (the founder's licence key) in a
# Community image's licence keyring, and refuses a Community release image without it. Lite and editionless
# images keep their keyring as staged (Lite frozen; FINDING LITE-OLD-KID).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LIB="$REPO_ROOT/scripts/productization/image/lib-licence-keyring.sh"
STAGE="$REPO_ROOT/packaging/image/scripts/02-stage-appliance-tag.sh"
die() { printf 'test_stage_licence_keyring: %s\n' "$*" >&2; exit 1; }
[[ -f $LIB ]] || die "missing $LIB"
# shellcheck source=scripts/productization/image/lib-licence-keyring.sh
source "$LIB"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
kr="$tmpdir/keyring"

# keyring FILE... : a fresh keyring holding FILE... (fixture text, not keys).
keyring() {
  local f
  rm -rf "$kr"
  mkdir -p "$kr"
  for f in "$@"; do printf 'fixture %s\n' "$f" >"$kr/$f"; done
}
holds() { [[ $(cd "$kr" && find . -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | tr '\n' ' ') == "$1" ]]; }

keyring amastan-2026-1.pub amastan-2026-2.pub
amastan_stage_licence_keyring "$kr" community false >/dev/null || die "community release with the founder key refused"
holds "amastan-2026-2.pub " || die "community keyring kept more than the founder key"
grep -qx 'fixture amastan-2026-2.pub' "$kr/amastan-2026-2.pub" || die "founder key content changed"
echo "OK community: only amastan-2026-2.pub kept"

keyring amastan-2026-2.pub notes.txt
amastan_stage_licence_keyring "$kr" community false >/dev/null || die "community refused"
holds "amastan-2026-2.pub " || die "community keyring kept a non-key file"
echo "OK community: other files dropped"

keyring amastan-2026-1.pub
if out=$(amastan_stage_licence_keyring "$kr" community false 2>&1); then die "community release without the founder key was accepted"; fi
[[ $out == *"amastan-2026-2.pub"* ]] || die "refusal does not name the founder key: $out"
holds "amastan-2026-1.pub " || die "refused stage changed the keyring"
echo "OK community release without the founder key: refused"

keyring amastan-2026-1.pub
out=$(amastan_stage_licence_keyring "$kr" community true 2>&1) || die "community dev build without the founder key refused"
[[ $out == *WARNING* ]] || die "community dev build without the founder key gave no WARNING"
holds "amastan-2026-1.pub " || die "dev build changed the keyring"
echo "OK community dev build without the founder key: WARNING, keyring kept"

for ed in lite ""; do
  keyring amastan-2026-1.pub amastan-2026-2.pub
  amastan_stage_licence_keyring "$kr" "$ed" false >/dev/null || die "edition '${ed}' refused"
  holds "amastan-2026-1.pub amastan-2026-2.pub " || die "edition '${ed}' changed the keyring"
  echo "OK edition '${ed:-none}': keyring unchanged"
done

# The stage script runs it on the staged tree, with the payload's edition, after the extract.
grep -q 'source "$REPO/scripts/productization/image/lib-licence-keyring.sh"' "$STAGE" || die "02-stage does not source the lib from the staged tree"
grep -q 'amastan_stage_licence_keyring "$KEYRING" "$IMAGE_EDITION"' "$STAGE" || die "02-stage does not call amastan_stage_licence_keyring"
grep -q '/var/lib/amastan-build/amastan-payload/edition' "$STAGE" || die "02-stage does not read the payload edition"
[[ $(grep -n 'rsync -a --delete' "$STAGE" | head -1 | cut -d: -f1) -lt $(grep -n 'amastan_stage_licence_keyring "$KEYRING"' "$STAGE" | cut -d: -f1) ]] ||
  die "02-stage prunes the keyring before the extract"
echo "test_stage_licence_keyring: OK"

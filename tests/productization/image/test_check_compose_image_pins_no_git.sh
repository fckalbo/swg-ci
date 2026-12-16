#!/usr/bin/env bash
# F-182: without .git, the pin check takes the ref from AMASTAN_PRODUCT_IMAGE_TAG (or the
# export manifest) and refuses the local-dev fallback in a release run.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHECK="$REPO_ROOT/scripts/release/check-compose-image-pins.sh"
ME=test_check_compose_image_pins_no_git
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || {
  # Without docker the check already fails closed; still prove local-dev is refused by
  # grepping the script's resolution path via a dry extract when docker is absent.
  if grep -n 'local-dev' "$CHECK" | grep -v '^\s*#' | grep -q 'echo local-dev'; then
    # Today's bug: silent local-dev fallback. This self-test fails until the fix lands.
    die "check-compose-image-pins.sh still falls back to echo local-dev (F-182)"
  fi
  # The behavioural proofs below (refuse a tree without .git and without a tag; pass with
  # AMASTAN_PRODUCT_IMAGE_TAG) need docker. Gate run: FAIL. Otherwise a visible SKIP that never
  # looks green (exit 2, like test_release_path_pristine.sh and verify-image-digests.sh).
  if [[ ${AMASTAN_REQUIRE_LIVE:-} == 1 ]]; then
    die "AMASTAN_REQUIRE_LIVE=1 but docker is missing: the no-.git refusal and product-tag proofs did not run"
  fi
  printf '%s: SKIP: docker is missing; the no-.git refusal and product-tag proofs did not run (exit 2)\n' "$ME"
  exit 2
}

REF=$(git -C "$REPO_ROOT" rev-parse --verify -q HEAD) || die "needs a git checkout"
fixture=$(mktemp -d "${TMPDIR:-/tmp}/pin-nogit.XXXXXX")
trap 'rm -rf "$fixture"' EXIT
git -C "$REPO_ROOT" archive --format=tar "$REF" | tar -x -C "$fixture"
# No .git in the fixture.
[[ ! -e $fixture/.git ]] || die "fixture unexpectedly has .git"

out=$(mktemp)
# Without a tag: must refuse, not invent local-dev.
set +e
env -u AMASTAN_PRODUCT_IMAGE_TAG -u AMASTAN_EXPORT_GIT_REF \
  bash "$CHECK" "$fixture" >"$out" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] || {
  sed 's/^/    /' "$out" >&2
  die "pin check passed on a tree without .git and without a product tag"
}
grep -qiE 'local-dev|no git|AMASTAN_PRODUCT_IMAGE_TAG|refusing' "$out" || {
  sed 's/^/    /' "$out" >&2
  die "refusal did not name the missing ref"
}

# With the product tag: must use it (and pass on an untouched export of HEAD).
if ! AMASTAN_PRODUCT_IMAGE_TAG="$REF" bash "$CHECK" "$fixture" >"$out" 2>&1; then
  sed 's/^/    /' "$out" >&2
  die "pin check failed on a no-git tree with AMASTAN_PRODUCT_IMAGE_TAG=$REF"
fi

printf '%s: OK\n' "$ME"

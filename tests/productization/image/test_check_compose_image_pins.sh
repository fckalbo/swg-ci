#!/usr/bin/env bash
# check-compose-image-pins: passes on the real tree, fails on a tree with one unpinned image,
# and fails there because of that image (not because the tree did not render).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHECK="$REPO_ROOT/scripts/release/check-compose-image-pins.sh"
die() { printf 'test_check_compose_image_pins: FAIL: %s\n' "$*" >&2; exit 1; }

# A check that cannot verify fails (it used to print SKIP and exit 0 without Docker).
command -v docker >/dev/null 2>&1 || die "docker is required"
REF=$(git -C "$REPO_ROOT" rev-parse --verify -q HEAD) || die "needs a git checkout"

if ! "$CHECK" "$REPO_ROOT"; then
  printf 'test_check_compose_image_pins: expected pass on real tree\n' >&2
  exit 1
fi

# The fixture is a complete tree (an export of HEAD), so that it renders: the earlier fixture
# copied a few files, its config/sku landed in the wrong place, and the check "failed as
# expected" on a missing SKU file without ever reaching an image.
fixture=$(mktemp -d "${TMPDIR:-/tmp}/pin-fixture.XXXXXX")
trap 'rm -rf "$fixture"' EXIT
git -C "$REPO_ROOT" archive --format=tar "$REF" | tar -x -C "$fixture"

# The check tags the product images with the git HEAD of the tree it renders (without .git:
# "local-dev", not a pin), so the fixture is a one-commit repository of its own.
git -C "$fixture" init -q
git -C "$fixture" add -A -f
git -C "$fixture" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false \
  commit -q -m "export of $REF"
if ! out=$("$CHECK" "$fixture" 2>&1); then
  printf '%s\n' "$out" >&2
  die "the untouched export of HEAD does not pass (the fixture must pass before it is broken)"
fi

# One unpinned service, added under the existing `services:` key (the earlier fixture appended
# a second `services:` block, a duplicate key: that file did not render either). No profile,
# so it is in the render whatever the argv enables.
sed -i '0,/^services:$/s//services:\n  redis-pin-test:\n    image: redis:8-alpine/' "$fixture/docker-compose.yml"
[[ $(grep -c '^  redis-pin-test:$' "$fixture/docker-compose.yml") -eq 1 && $(grep -c '^services:$' "$fixture/docker-compose.yml") -eq 1 ]] ||
  die "could not add the unpinned service to the fixture"

if out=$("$CHECK" "$fixture" 2>&1); then
  printf '%s\n' "$out" >&2
  die "expected fail on unpinned fixture"
fi
if printf '%s\n' "$out" | grep -qi 'docker compose config failed'; then
  printf '%s\n' "$out" >&2
  die "the fixture did not render"
fi
unpinned=$(printf '%s\n' "$out" | grep -c 'unpinned: service=' || true)
if [[ $unpinned -ne 1 ]] || ! printf '%s\n' "$out" | grep -q 'unpinned: service=redis-pin-test image=redis:8-alpine'; then
  printf '%s\n' "$out" >&2
  die "the check failed, but not on exactly the one unpinned image ($unpinned unpinned lines)"
fi

printf 'test_check_compose_image_pins: OK\n'

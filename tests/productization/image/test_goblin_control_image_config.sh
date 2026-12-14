#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/release/lib-goblin-catalog.sh
source "$REPO_ROOT/scripts/release/lib-goblin-catalog.sh"
# shellcheck source=scripts/release/lib-goblin-vendor.sh
source "$REPO_ROOT/scripts/release/lib-goblin-vendor.sh"

amastan_goblin_image_env_matches_pin || {
  printf 'test_goblin_control_image_config: config/goblin/IMAGE out of sync with third_party/goblin/PIN\n' >&2
  exit 1
}

got=$(amastan_goblin_control_image) || exit 1
# shellcheck disable=SC1090
source "$REPO_ROOT/config/goblin/IMAGE"
[[ "$got" == "$GOBLIN_CONTROL_IMAGE" ]] || {
  printf 'test_goblin_control_image_config: got %s expected %s\n' "$got" "$GOBLIN_CONTROL_IMAGE" >&2
  exit 1
}

pin_tag=$(amastan_goblin_pin_tag)
if ! printf '%s\n' "$got" | grep -qF ":${pin_tag}"; then
  printf 'test_goblin_control_image_config: expected PIN tag %s in control image\n' "$pin_tag" >&2
  exit 1
fi

out=$("$REPO_ROOT/scripts/release/export-images.sh" --print 2>&1) || {
  printf '%s\n' "$out" >&2
  exit 1
}
if ! printf '%s\n' "$out" | grep -Fq "$got"; then
  printf 'test_goblin_control_image_config: export --print missing %s\n' "$got" >&2
  exit 1
fi

printf 'test_goblin_control_image_config: OK\n'
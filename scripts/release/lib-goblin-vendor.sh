#!/usr/bin/env bash
# Vendored Goblin (third_party/goblin/PIN) — image tags and catalog path for release.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GOBLIN_PIN_FILE="${AMASTAN_GOBLIN_PIN_FILE:-$REPO_ROOT/third_party/goblin/PIN}"
GOBLIN_VENDOR_CATALOG="${AMASTAN_GOBLIN_VENDOR_CATALOG:-$REPO_ROOT/third_party/goblin/catalog/images.json}"
GOBLIN_IMAGE_FILE="${AMASTAN_GOBLIN_IMAGE_FILE:-$REPO_ROOT/config/goblin/IMAGE}"

gv_die() { printf 'lib-goblin-vendor: %s\n' "$*" >&2; exit 1; }

amastan_goblin_pin_commit() {
  [[ -f "$GOBLIN_PIN_FILE" ]] || gv_die "missing vendored Goblin PIN: $GOBLIN_PIN_FILE"
  local line
  line=$(grep -E '^commit=' "$GOBLIN_PIN_FILE" | head -1) || gv_die "PIN missing commit= line"
  printf '%s' "${line#commit=}"
}

amastan_goblin_pin_tag() {
  local commit len
  commit=$(amastan_goblin_pin_commit)
  len="${AMASTAN_GOBLIN_PIN_TAG_LEN:-7}"
  [[ ${#commit} -ge "$len" ]] || gv_die "PIN commit too short: $commit"
  printf '%s' "${commit:0:len}"
}

amastan_goblin_load_image_env() {
  local tag
  tag=$(amastan_goblin_pin_tag)
  if [[ -f "$GOBLIN_IMAGE_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$GOBLIN_IMAGE_FILE"
  fi
  GOBLIN_VENDORED_COMMIT="${GOBLIN_VENDORED_COMMIT:-$(amastan_goblin_pin_commit)}"
  GOBLIN_CONTROL_IMAGE="${GOBLIN_CONTROL_IMAGE:-goblin-control:${tag}}"
  GOBLIN_RUNNER_IMAGE="${GOBLIN_RUNNER_IMAGE:-goblin-runner:${tag}}"
  export GOBLIN_VENDORED_COMMIT GOBLIN_CONTROL_IMAGE GOBLIN_RUNNER_IMAGE
}

amastan_goblin_image_env_matches_pin() {
  amastan_goblin_load_image_env
  [[ "$GOBLIN_VENDORED_COMMIT" == "$(amastan_goblin_pin_commit)" ]] || return 1
  local tag
  tag=$(amastan_goblin_pin_tag)
  [[ "$GOBLIN_CONTROL_IMAGE" == *":${tag}" ]] || return 1
  [[ "$GOBLIN_RUNNER_IMAGE" == *":${tag}" ]] || return 1
  return 0
}
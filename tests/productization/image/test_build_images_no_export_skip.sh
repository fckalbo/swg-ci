#!/usr/bin/env bash
# build-images must use a full worktree (export-ignore would drop admin-ui) and must not SKIP admin-ui.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BF="$REPO_ROOT/scripts/release/build-images.sh"

grep -q 'worktree add --detach' "$BF" || {
  printf 'test_build_images_no_export_skip: expected detached worktree in build-images.sh\n' >&2
  exit 1
}

if grep -qE 'git .*archive' "$BF"; then
  printf 'test_build_images_no_export_skip: build-images must not invoke git archive (export-ignore)\n' >&2
  exit 1
fi

grep -q 'SKIP admin-ui' "$BF" && {
  printf 'test_build_images_no_export_skip: build-images must not silently SKIP admin-ui\n' >&2
  exit 1
}

grep -q 'VITE_SWG_DATA_IP=127.0.0.1' "$BF" && {
  printf 'test_build_images_no_export_skip: build-images must not bake loopback VITE_SWG_DATA_IP\n' >&2
  exit 1
}

printf 'test_build_images_no_export_skip: OK\n'
#!/usr/bin/env bash
# Without docker: verify-image-digests must exit 2 (F-183). A missing tool can never look green.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/release/verify-image-digests.sh"

if ! command -v docker >/dev/null 2>&1; then
  set +e
  out=$("$SCRIPT" 2>&1)
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    printf 'test_verify_image_digests: FAIL: exited 0 without docker (want exit 2)\n' >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  if [[ $rc -ne 2 ]]; then
    printf 'test_verify_image_digests: FAIL: exit %s without docker, want 2\n' "$rc" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  if ! printf '%s\n' "$out" | grep -q 'SKIP: docker not installed'; then
    printf 'test_verify_image_digests: expected SKIP reason when docker missing\n' >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  printf 'test_verify_image_digests: OK (exit 2 without docker)\n'
  exit 0
fi

if ! "$SCRIPT"; then
  printf 'test_verify_image_digests: verify failed on runner (digest or network)\n' >&2
  exit 1
fi
printf 'test_verify_image_digests: OK\n'
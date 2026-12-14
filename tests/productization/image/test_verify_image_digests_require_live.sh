#!/usr/bin/env bash
# F-183 / F-181 companion: without docker, verify-image-digests exits non-zero (exit 2),
# and AMASTAN_REQUIRE_LIVE=1 makes the self-test fail instead of soft-skipping.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/release/verify-image-digests.sh"
SELF="$REPO_ROOT/tests/productization/image/test_verify_image_digests.sh"
ME=test_verify_image_digests_require_live
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

# Hide docker even when installed. PATH=/usr/bin:/bin does not hide it where docker is
# /usr/bin/docker, so build a bin dir that links every executable of /usr/bin and /bin
# except docker and docker-*, and use that dir alone as PATH.
out=$(mktemp)
NODOCKER_BIN=$(mktemp -d)
trap 'rm -f "$out"; rm -rf "$NODOCKER_BIN"' EXIT
declare -A nodocker_seen=()
nodocker_links=()
for f in /usr/bin/* /bin/*; do
  b=${f##*/}
  case $b in docker | docker-*) continue ;; esac
  [[ -x $f && ! -d $f && -z ${nodocker_seen[$b]:-} ]] || continue
  nodocker_seen[$b]=1
  nodocker_links+=("$f")
done
ln -s -t "$NODOCKER_BIN" "${nodocker_links[@]}"
EMPTY_PATH="$NODOCKER_BIN"
[[ -z $(PATH="$EMPTY_PATH"; command -v docker 2>/dev/null) ]] || die "docker still on the hidden PATH"

set +e
PATH="$EMPTY_PATH" "$SCRIPT" >"$out" 2>&1
rc=$?
set -e
if [[ $rc -eq 0 ]]; then
  sed 's/^/    /' "$out" >&2
  die "verify-image-digests exited 0 without docker (want exit 2)"
fi
[[ $rc -eq 2 ]] || {
  sed 's/^/    /' "$out" >&2
  die "verify-image-digests without docker: exit $rc, want 2"
}
grep -q 'SKIP: docker not installed' "$out" || {
  sed 's/^/    /' "$out" >&2
  die "expected SKIP reason on stderr"
}

# The image self-test must not exit 0 for "OK (SKIP without docker)" any more: it expects exit 2.
set +e
PATH="$EMPTY_PATH" bash "$SELF" >"$out" 2>&1
rc=$?
set -e
[[ $rc -eq 0 ]] || {
  sed 's/^/    /' "$out" >&2
  die "test_verify_image_digests should pass when the script exits 2 without docker"
}
grep -q 'OK' "$out" || die "self-test did not print OK"

# AMASTAN_REQUIRE_LIVE=1: a soft-skip path in a sibling image test must go non-zero.
# Use export-images dedupe test as the owned skip-path sample.
DEDUP="$REPO_ROOT/tests/productization/image/test_export_images_dedupe_save.sh"
set +e
PATH="$EMPTY_PATH" AMASTAN_REQUIRE_LIVE=1 bash "$DEDUP" >"$out" 2>&1
rc=$?
set -e
[[ $rc -ne 0 ]] || {
  sed 's/^/    /' "$out" >&2
  die "test_export_images_dedupe_save exited 0 under AMASTAN_REQUIRE_LIVE=1 without docker"
}
grep -qiE 'AMASTAN_REQUIRE_LIVE|docker' "$out" || {
  sed 's/^/    /' "$out" >&2
  die "dedupe test did not name the missing tool under AMASTAN_REQUIRE_LIVE=1"
}

printf '%s: OK\n' "$ME"

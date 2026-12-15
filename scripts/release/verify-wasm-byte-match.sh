#!/usr/bin/env bash
# F-064: fail unless a rebuild of the Wasm filter matches the committed binary.
#
# Modes:
#   --committed PATH --rebuild PATH
#       Compare two existing files (fixture / prebuilt). Used by unit tests.
#   --committed PATH --from-source [--repo-root DIR] [--output PATH]
#       Rebuild via scripts/build-wasm-filter.sh into OUTPUT (temp by default)
#       and cmp against COMMITTED. Missing cargo/toolchain is a hard failure
#       (never a soft pass).
set -euo pipefail

die() { printf 'verify-wasm-byte-match: %s\n' "$*" >&2; exit 1; }
log() { printf 'verify-wasm-byte-match: %s\n' "$*" >&2; }

COMMITTED=""
REBUILD=""
FROM_SOURCE=0
REPO_ROOT=""
OUTPUT=""

usage() {
  cat <<'EOF'
Usage:
  verify-wasm-byte-match.sh --committed PATH --rebuild PATH
  verify-wasm-byte-match.sh --committed PATH --from-source [--repo-root DIR] [--output PATH]

Byte-for-byte compare (cmp -s). Mismatch or missing inputs exit non-zero.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --committed) shift; COMMITTED=${1:?}; shift ;;
    --rebuild) shift; REBUILD=${1:?}; shift ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --repo-root) shift; REPO_ROOT=${1:?}; shift ;;
    --output) shift; OUTPUT=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $COMMITTED ]] || die "--committed is required"
[[ -f $COMMITTED ]] || die "committed wasm not found: $COMMITTED"

if [[ $FROM_SOURCE -eq 1 ]]; then
  if [[ -z $REPO_ROOT ]]; then
    REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  fi
  BUILD="$REPO_ROOT/scripts/build-wasm-filter.sh"
  [[ -x $BUILD || -f $BUILD ]] || die "missing build script: $BUILD"
  command -v cargo >/dev/null 2>&1 || die "cargo not found on PATH (install Rust 1.82.0 + wasm32-unknown-unknown; refusing soft-pass)"
  command -v rustc >/dev/null 2>&1 || die "rustc not found on PATH (refusing soft-pass)"

  cleanup_out=0
  if [[ -z $OUTPUT ]]; then
    OUTPUT=$(mktemp "${TMPDIR:-/tmp}/amastan-wasm-rebuild.XXXXXX.wasm")
    cleanup_out=1
  fi
  # shellcheck disable=SC2064
  trap '[[ $cleanup_out -eq 1 ]] && rm -f "$OUTPUT"' EXIT

  log "rebuilding Wasm via $BUILD --output $OUTPUT"
  bash "$BUILD" --output "$OUTPUT" --repo-root "$REPO_ROOT"
  REBUILD=$OUTPUT
fi

[[ -n $REBUILD ]] || die "provide --rebuild PATH or --from-source"
[[ -f $REBUILD ]] || die "rebuild wasm not found: $REBUILD"

c_sum=$(sha256sum "$COMMITTED" | awk '{print $1}')
r_sum=$(sha256sum "$REBUILD" | awk '{print $1}')
if ! cmp -s "$COMMITTED" "$REBUILD"; then
  die "Wasm byte mismatch: committed=$c_sum rebuild=$r_sum (committed=$COMMITTED rebuild=$REBUILD)"
fi
log "OK byte match sha256=$c_sum"

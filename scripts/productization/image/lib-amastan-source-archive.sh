#!/usr/bin/env bash
# Build the G2 /opt/amastan source tar as a git-archive allowlist (not the full tree).
set -euo pipefail

LIB_AMASTAN_SOURCE_ARCHIVE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${LIB_AMASTAN_SOURCE_ARCHIVE_DIR}/../../.." && pwd)"
DEFAULT_MANIFEST="${REPO_ROOT}/packaging/image/amastan-source-paths.txt"

# Its own name: this file is sourced (build-qcow2.sh, tests), and a `die` defined here replaced
# the caller's, so every later error of build-qcow2.sh carried this library's prefix.
amastan_source_archive_die() { printf 'lib-amastan-source-archive: %s\n' "$*" >&2; exit 1; }

amastan_source_manifest_path() {
  printf '%s\n' "${AMASTAN_SOURCE_PATHS_FILE:-$DEFAULT_MANIFEST}"
}

# Print one relative path per line (comments and blanks skipped).
amastan_source_archive_paths() {
  local manifest
  manifest="$(amastan_source_manifest_path)"
  [[ -f $manifest ]] || amastan_source_archive_die "missing manifest: $manifest"
  while IFS= read -r line || [[ -n $line ]]; do
    line="${line%%#*}"
    line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -n $line ]] || continue
    printf '%s\n' "$line"
  done <"$manifest"
}

# Args: git-ref output.tar[.zst]
amastan_git_archive_source() {
  local ref=$1 out=$2
  local manifest paths=()
  manifest="$(amastan_source_manifest_path)"
  while IFS= read -r p; do
    paths+=("$p")
  done < <(amastan_source_archive_paths)
  ((${#paths[@]} > 0)) || amastan_source_archive_die "manifest has no paths: $manifest"
  local i
  for i in "${paths[@]}"; do
    if git -C "$REPO_ROOT" cat-file -e "${ref}:${i}" 2>/dev/null; then
      continue
    fi
    if git -C "$REPO_ROOT" ls-tree "${ref}" "${i%/}/" 2>/dev/null | grep -q .; then
      continue
    fi
    amastan_source_archive_die "ref ${ref} missing manifest path: ${i}"
  done
  case "$out" in
    *.zst)
      git -C "$REPO_ROOT" archive --format=tar "$ref" "${paths[@]}" | zstd -T0 -f -o "$out"
      ;;
    *)
      git -C "$REPO_ROOT" archive --format=tar "$ref" "${paths[@]}" -o "$out"
      ;;
  esac
}
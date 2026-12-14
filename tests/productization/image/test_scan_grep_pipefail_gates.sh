#!/usr/bin/env bash
# Security gates must not use: grep -R ... | grep -q .  (false PASS under pipefail).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
die() { printf 'test_scan_grep_pipefail_gates: %s\n' "$*" >&2; exit 1; }

bad=0
while IFS= read -r -d '' f; do
  if grep -q 'pipefail' "$f" && grep -qE 'grep -R[^|]*\|' "$f" && grep -qE 'grep -q[[:space:]]' "$f"; then
    printf 'suspect pattern (grep -R | grep -q): %s\n' "${f#$REPO_ROOT/}" >&2
    bad=1
  fi
done < <(find "$REPO_ROOT/scripts/productization" "$REPO_ROOT/packaging/image/scripts" \
  -type f -name '*.sh' -print0 2>/dev/null)

[[ $bad -eq 0 ]] || die "fix pipefail gates to use hit=\$(... | head -n 1)"
printf 'test_scan_grep_pipefail_gates: OK\n'
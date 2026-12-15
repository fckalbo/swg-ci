#!/usr/bin/env bash
# W4-S / F-072: GitHub Actions refs are full commit SHAs (40 hex), not floating @vN tags.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHECK="$REPO_ROOT/scripts/release/check-workflow-action-pins.sh"
WF_DIR="$REPO_ROOT/.github/workflows"

die() { printf 'test_workflow_action_pins: %s\n' "$*" >&2; exit 1; }

[[ -x $CHECK ]] || die "missing executable $CHECK"
[[ -d $WF_DIR ]] || die "missing $WF_DIR"

"$CHECK" --workflows-dir "$WF_DIR" || die "check-workflow-action-pins failed on repo workflows"

# Synthetic floating pin must be rejected (isolated dir).
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/bad" "$tmpdir/good"
cat >"$tmpdir/bad/bad.yml" <<'YAML'
name: bad
on: push
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
YAML
set +e
out=$("$CHECK" --workflows-dir "$tmpdir/bad" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "checker must reject floating @v4 (got exit 0)"
printf '%s\n' "$out" | grep -q FLOATING || die "expected FLOATING in checker output for @v4"

# Synthetic digest/SHA pin must be accepted (separate dir; no leftover floating file).
cat >"$tmpdir/good/good.yml" <<'YAML'
name: good
on: push
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
YAML
"$CHECK" --workflows-dir "$tmpdir/good" || die "checker must accept 40-char commit SHA pins"

printf 'test_workflow_action_pins: OK\n'

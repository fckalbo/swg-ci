#!/usr/bin/env bash
# W4-HW-d P3: grow-later states which volume grows before applying free space.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$REPO_ROOT/packaging/image/files/amastan-grow-later"
ME=test_w4hwd_grow_volume_confirm
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -x $SCRIPT ]] || die "missing $SCRIPT"

# Dry announcement: script must print the target LV/volume before the lvextend command.
grep -qE 'will grow volume' "$SCRIPT" || die "grow-later must print which volume will grow before confirming/applying"
# Must announce before the lvextend invocation (ignore comments).
ann=$(grep -nE 'will grow volume' "$SCRIPT" | head -1 | cut -d: -f1 || true)
ext=$(grep -nE '^[[:space:]]*lvextend ' "$SCRIPT" | head -1 | cut -d: -f1 || true)
[[ -n $ann ]] || die "grow-later must print which volume will grow before confirming/applying"
[[ -n $ext ]] || die "grow-later missing lvextend command"
[[ $ann -lt $ext ]] || die "volume announcement (line $ann) must come before lvextend (line $ext)"
pass "grow-later announces volume before lvextend"

echo "$ME: OK"

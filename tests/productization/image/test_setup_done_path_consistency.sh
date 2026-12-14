#!/usr/bin/env bash
# Backend audit 2026-11 (BE-I01): every unit or script that waits for Setup must test the
# file Setup writes (/etc/amastan/setup.done, appliance-cli/internal/stackenv/paths.go).
# amastan-token-renew checks /var/lib/amastan/setup.done, which nothing writes, so the
# daily classify-token renewal never runs. This test lists the known offenders and fails
# on any new one, and also fails once the known one is fixed (drop it from KNOWN then).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
die() { printf 'test_setup_done_path_consistency: %s\n' "$*" >&2; exit 1; }
cd "$REPO_ROOT"
grep -q '"/etc/amastan/setup.done"' appliance-cli/internal/stackenv/paths.go \
  || die "Setup no longer writes /etc/amastan/setup.done: update this test"
KNOWN=(packaging/image/files/amastan-token-renew packaging/image/files/amastan-token-renew.service)
mapfile -t bad < <(grep -rlE '/[a-z/]+/setup\.done' packaging scripts appliance-cli \
  --include='*.service' --include='*.timer' --include='*.sh' --include='*.go' 2>/dev/null \
  | xargs -r grep -lE '/(var/lib|run|opt)/amastan/setup\.done' || true)
mapfile -t bad2 < <(grep -lE '/(var/lib|run|opt)/amastan/setup\.done' packaging/image/files/* 2>/dev/null || true)
declare -A seen=()
for f in "${bad[@]}" "${bad2[@]}"; do [[ -n $f ]] && seen[$f]=1; done
for f in "${!seen[@]}"; do
  [[ " ${KNOWN[*]} " == *" $f "* ]] || die "$f waits for a setup.done path Setup never writes"
done
for f in "${KNOWN[@]}"; do
  [[ -n ${seen[$f]:-} ]] || die "BE-I01 fixed in $f: remove it from KNOWN"
done
echo "test_setup_done_path_consistency: OK (known: BE-I01 x${#KNOWN[@]})"

#!/usr/bin/env bash
# Backend audit 2026-11 (BE-I01), broken hunt 2026-12-21 (OPS-09): every unit or script that
# waits for Setup must test the file Setup writes (/etc/amastan/setup.done,
# appliance-cli/internal/stackenv/paths.go). amastan-token-renew checked /var/lib/amastan/setup.done,
# which nothing writes, so the daily classify-token renewal never ran. No offender is tolerated.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
die() { printf 'test_setup_done_path_consistency: %s\n' "$*" >&2; exit 1; }
cd "$REPO_ROOT"
grep -q '"/etc/amastan/setup.done"' appliance-cli/internal/stackenv/paths.go \
  || die "Setup no longer writes /etc/amastan/setup.done: update this test"
setup_done=$(grep -oE 'defaultSetupDone[[:space:]]*=[[:space:]]*"[^"]+"' appliance-cli/internal/stackenv/paths.go \
  | sed -E 's/.*"([^"]+)"/\1/')
[[ $setup_done == /etc/amastan/setup.done ]] || die "Setup writes '$setup_done', not /etc/amastan/setup.done: update this test"
# The renewal job and its unit must wait for exactly that file (the job's default, the unit's condition).
renew=packaging/image/files/amastan-token-renew
unit=packaging/image/files/amastan-token-renew.service
# RULING (CTO) W9-SEC1 R1: the job's path is W9-1's gated form (a test path only under the
# disposable-VM marker); its fixed path is still exactly the file Setup writes, and the job tests it.
grep -qxF "SETUP_DONE=\$(renew_test_gated_path AMASTAN_SETUP_DONE $setup_done)" "$renew" \
  || die "$renew does not default to $setup_done"
grep -qF '[[ -f $SETUP_DONE ]]' "$renew" || die "$renew does not test its setup.done path"
grep -qxF "ConditionPathExists=$setup_done" "$unit" || die "$unit does not wait for $setup_done"
mapfile -t bad < <(grep -rlE '/[a-z/]+/setup\.done' packaging scripts appliance-cli \
  --include='*.service' --include='*.timer' --include='*.sh' --include='*.go' 2>/dev/null \
  | xargs -r grep -lE '/(var/lib|run|opt)/amastan/setup\.done' || true)
mapfile -t bad2 < <(grep -lE '/(var/lib|run|opt)/amastan/setup\.done' packaging/image/files/* 2>/dev/null || true)
declare -A seen=()
for f in "${bad[@]}" "${bad2[@]}"; do [[ -n $f ]] && seen[$f]=1; done
for f in "${!seen[@]}"; do
  die "$f waits for a setup.done path Setup never writes"
done
echo "test_setup_done_path_consistency: OK"

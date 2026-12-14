#!/usr/bin/env bash
# ForceCommand-safe CI gate: verify-*.sh that flip FF_* must source lib-ff-exit-trap / ff_trap_capture.
# Soft list — scripts that only mention FF in comments are ignored via grep for export/--enable-ff.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
missing=0
while IFS= read -r f; do
  [[ -f "$f" ]] || continue
  # Skip this checker and lib itself
  case "$f" in
    *check-ff-exit-traps.sh|*lib-ff-exit-trap.sh) continue ;;
  esac
  # Only scripts that actually export FF or call --enable-ff (not mere greps/hints).
  if grep -Eq 'export[[:space:]]+FF_[A-Z0-9_]+|--enable-ff' "$f"; then
    if ! grep -Eq 'lib-ff-exit-trap|ff_trap_capture' "$f"; then
      echo "FAIL: $f flips FF but missing EXIT trap helper"
      missing=1
    else
      echo "OK: $f has FF EXIT trap"
    fi
  fi
done < <(find scripts/appliance -maxdepth 1 -name 'verify-*.sh' | sort)
# Always require recent road_26 / PR29–31 verifies
for f in \
  scripts/appliance/verify-pr29-proxy-compliance.sh \
  scripts/appliance/verify-pr30-dns-honesty.sh \
  scripts/appliance/verify-pr31-casb-ai-deepen.sh \
  scripts/appliance/verify-road26-ff1-harden.sh
do
  [[ -f "$f" ]] || continue
  grep -Eq 'lib-ff-exit-trap|ff_trap_capture|check-ff-exit-traps' "$f" \
    || { echo "FAIL: required $f missing trap/check reference"; missing=1; }
done
[[ "$missing" -eq 0 ]] || exit 1
echo "PASS check-ff-exit-traps"

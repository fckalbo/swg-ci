#!/usr/bin/env bash
# Run appliance Tier B manual scripts (interactive). Set TIERB_RESULTS for combined TSV.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
DIR="$ROOT/scripts/appliance/tier-b-manual"
export TIERB_RESULTS="${TIERB_RESULTS:-$ROOT/benchmark-results/tier-b-manual-results.tsv}"
mkdir -p "$(dirname "$TIERB_RESULTS")"
touch "$TIERB_RESULTS"

echo "==> SWG Tier B appliance pack"
echo "Results: $TIERB_RESULTS"
echo ""

run_one() {
  local script="$1"
  [[ -x "$script" ]] || chmod +x "$script"
  echo "======== $(basename "$script") ========"
  "$script" || true
  echo ""
}

for s in "$DIR"/SWG-OBS-*.sh; do [[ -f "$s" ]] && run_one "$s"; done
echo "--- HA scripts require maintenance window confirmation ---"
for s in "$DIR"/SWG-HA-*.sh; do [[ -f "$s" ]] && run_one "$s"; done

echo "Done. Review $TIERB_RESULTS"

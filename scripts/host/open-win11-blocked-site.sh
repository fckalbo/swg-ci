#!/usr/bin/env bash
# Open Edge on WIN11-01 (console user Administrateur) at a URL the SWG proxy
# must 403, then pull a desktop PNG. Default: a real hostname already on the
# live blocklist (not qa-block-*.test).
#
# Usage:
#   ./scripts/host/open-win11-blocked-site.sh
#   ./scripts/host/open-win11-blocked-site.sh http://some-blocked.example/
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=amastan-lab/lab-contract.env
source "$ROOT/scripts/host/amastan-lab/lab-contract.env"
URL="${1:-}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${OUT_DIR:-$ROOT/docs/audits/fable-function-states-2026-10-15/win11-blocked-browser-${STAMP}}"
mkdir -p "${OUT_DIR}"

if [[ -z "${URL}" ]]; then
  echo "==> pick live 403 URL on appliance"
  rsync -az -e 'ssh -o BatchMode=yes' \
    "$ROOT/scripts/appliance/pick-live-block-url.sh" \
    swg@192.168.122.78:/home/swg/swg-project/scripts/appliance/
  PICK="$(ssh -o BatchMode=yes swg@192.168.122.78 \
    /home/swg/swg-project/scripts/appliance/pick-live-block-url.sh)"
  echo "${PICK}"
  URL="$(printf '%s\n' "${PICK}" | awk -F= '/^BLOCK_URL=/{print $2; exit}')"
  [[ -n "${URL}" ]] || { echo "FAIL: appliance did not print BLOCK_URL" >&2; exit 1; }
fi
echo "FACT url=${URL} out=${OUT_DIR}"

SHOT_PREFIX="${SHOT_PREFIX:-win11-blocked-browser}"
export SHOT_PREFIX
"$ROOT/scripts/host/screenshot-win11-block-page.sh" "${URL}" "${OUT_DIR}"

echo "OPEN_WIN11_BLOCKED_DONE url=${URL} out=${OUT_DIR}"

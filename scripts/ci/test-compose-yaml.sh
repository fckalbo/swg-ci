#!/usr/bin/env bash
# Parse-check every compose/*.yml overlay (Docker merges with a minimal base).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# shellcheck source=scripts/ci/ensure-compose-secret-stubs.sh
source "${ROOT}/scripts/ci/ensure-compose-secret-stubs.sh"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker required" >&2
  exit 2
fi

ENV_FILE="${ROOT}/config/fixtures/compose-locks.env"
BASE=(
  docker compose --env-file "${ENV_FILE}"
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
)

fail=0
# compose/archive: legacy pilot/email fragments; live deploy uses archive files via explicit -f
# in deploy-appliance.sh but not merged in this overlay-only check (pilot.yml needs extra base files).
while IFS= read -r -d '' f; do
  case "${f}" in
    *"/compose/archive/"*) continue ;;
  esac
  echo "==> YAML parse: ${f#${ROOT}/}"
  if ! "${BASE[@]}" -f "${f}" config --no-interpolate -q >/dev/null 2>&1; then
    echo "FAIL: ${f}" >&2
    fail=1
  else
    echo "OK: ${f#${ROOT}/}"
  fi
done < <(find "${ROOT}/compose" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z)

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "OK: compose/ YAML parse"
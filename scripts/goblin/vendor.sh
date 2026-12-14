#!/usr/bin/env bash
# Re-vendor third_party/goblin from an upstream goblin checkout at a fixed commit.
# Usage: scripts/goblin/vendor.sh <goblin-checkout-dir> <commit-ish>
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/goblin/vendor.sh <goblin-checkout> <commit>

Copies control/, runner/, catalog/, deploy/appliance/,
scripts/g0-session-firewall.sh (run by the host firewall unit), selected docs/,
LICENSE, NOTICE, requirements.txt into third_party/goblin/ and rewrites PIN.
EOF
}

if [[ $# -ne 2 ]]; then
  usage >&2
  exit 2
fi

SRC_ROOT="$(cd "$1" && pwd)"
COMMIT="$2"
DEST="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/third_party/goblin"

if [[ ! -d "${SRC_ROOT}/.git" ]]; then
  echo "ERROR: ${SRC_ROOT} is not a git checkout" >&2
  exit 1
fi

if ! git -C "${SRC_ROOT}" cat-file -e "${COMMIT}^{commit}" 2>/dev/null; then
  echo "ERROR: commit ${COMMIT} not found in ${SRC_ROOT}" >&2
  exit 1
fi

FULL_SHA="$(git -C "${SRC_ROOT}" rev-parse "${COMMIT}")"

COPY_PATHS=(
  control
  runner
  catalog
  deploy/appliance
  scripts/g0-session-firewall.sh
  docs/appliance-mode.md
  docs/amastan-hop.md
  docs/hop-client.md
  LICENSE
  NOTICE
  requirements.txt
)

mkdir -p "${DEST}"

git -C "${SRC_ROOT}" archive "${FULL_SHA}" -- "${COPY_PATHS[@]}" | tar -x -C "${DEST}"

PIN="${DEST}/PIN"
{
  echo "# Vendored from the goblin repo (Kabdi-Kalboddine/goblin)."
  echo "# Do not edit here. Change goblin, then re-vendor with scripts/goblin/vendor.sh (A2 round 3)."
  echo "commit=${FULL_SHA}"
  echo "files:"
  (
    cd "${DEST}"
    find . -type f ! -path './PIN' | LC_ALL=C sort | while read -r rel; do
      rel="${rel#./}"
      sum="$(sha256sum "${rel}" | awk '{print $1}')"
      printf '%s  ./%s\n' "${sum}" "${rel}"
    done
  )
} >"${PIN}"

echo "OK: vendored goblin ${FULL_SHA} -> ${DEST}"
echo "     $(grep -c '^[0-9a-f]' "${PIN}" || true) files pinned"
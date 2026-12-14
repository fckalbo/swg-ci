#!/usr/bin/env bash
# Save Goblin appliance images to one tarball + sha256 (G2 preload).
# Usage: save-images.sh [output-dir]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${1:-${ROOT}/dist/goblin-images}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TARBALL="${OUT_DIR}/goblin-appliance-${STAMP}.tar"
SUM="${TARBALL}.sha256"

mkdir -p "${OUT_DIR}"

TAGS=(
  goblin-control:local
  goblin-runner:local
  docker.io/library/caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d
  coturn/coturn:4.6.2@sha256:4873c54f213ec81f6b4c4c4938b69c922f50b2293ded427f5191472b9a127227
)

SESSION_PULLS="$(python3 - <<'PY' "${ROOT}"
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
data = json.loads((root / "third_party/goblin/catalog/images.json").read_text(encoding="utf-8"))
for img in data.get("images") or []:
    if img.get("id") == "tor-browser":
        continue
    dig = (img.get("digest") or "").strip()
    repo = (img.get("repo") or "").strip()
    if dig.startswith("sha256:") and repo:
        print(f"{repo}@{dig}")
    elif img.get("ref"):
        print(img["ref"])
PY
)"

mapfile -t SESSION_ARR <<<"${SESSION_PULLS}"
TAGS+=("${SESSION_ARR[@]}")

present=()
for img in "${TAGS[@]}"; do
  [[ -z "${img}" ]] && continue
  if docker image inspect "${img}" >/dev/null 2>&1; then
    present+=("${img}")
  else
    echo "WARN: image not present, skipping save: ${img}" >&2
  fi
done

if ((${#present[@]} == 0)); then
  echo "ERROR: no images to save; run scripts/goblin/build-images.sh first" >&2
  exit 1
fi

docker save -o "${TARBALL}" "${present[@]}"
sha256sum "${TARBALL}" | tee "${SUM}"

echo "OK: ${TARBALL}"
echo "     $(wc -c <"${TARBALL}") bytes, ${#present[@]} images"
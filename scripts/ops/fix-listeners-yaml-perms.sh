#!/usr/bin/env bash
# Fix root-owned config/dynamic/listeners.yaml after Docker volume mounts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET="${ROOT}/config/dynamic/listeners.yaml"

if [[ ! -f "$TARGET" ]]; then
  echo "Missing $TARGET" >&2
  exit 1
fi

owner="$(stat -c '%U' "$TARGET" 2>/dev/null || stat -f '%Su' "$TARGET")"
if [[ "$owner" == "$(whoami)" ]]; then
  echo "OK: $TARGET already owned by $(whoami)"
  exit 0
fi

if [[ -w "$TARGET" ]]; then
  echo "OK: $TARGET is writable"
  exit 0
fi

echo "File owned by $owner — attempting chown (may need sudo)..."
if chown "$(whoami):$(id -gn)" "$TARGET" 2>/dev/null; then
  echo "Fixed ownership."
  exit 0
fi

if command -v sudo >/dev/null 2>&1; then
  sudo chown "$(whoami):$(id -gn)" "$TARGET"
  echo "Fixed ownership via sudo."
  exit 0
fi

echo "Cannot fix permissions. Re-render via: ./scripts/runtime/reload-envoy-listeners.sh" >&2
exit 1

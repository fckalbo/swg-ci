#!/usr/bin/env bash
# Generate MongoDB replica-set keyFile (same content on all rs members). chmod 400 before use.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/config/mongo/keyfile}"
mkdir -p "$(dirname "$OUT")"
if [[ -f "$OUT" ]]; then
  echo "Keyfile already exists: $OUT (delete to regenerate)" >&2
  exit 1
fi
if [[ -d "$OUT" ]]; then
  echo "ERROR: $OUT is a directory; remove it before generating the keyfile." >&2
  exit 1
fi
openssl rand -base64 756 | tr -d '\n' >"$OUT"
chmod 400 "$OUT"
echo "Wrote $OUT (mode 400). Mount as /etc/mongo/keyfile in compose."

#!/usr/bin/env bash
# Scoped Go tests for the Windows agent (not vs live HA).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="${PATH:-}:/usr/local/go/bin:/usr/lib/go/bin:/snap/bin:/home/swg/go/bin:/home/swg/sdk/go/bin"
if ! command -v go >/dev/null 2>&1; then
  echo "WARN: go not on PATH — skipping host go test" >&2
  exit 0
fi
cd "${ROOT}/pilot-connector"
go test ./...

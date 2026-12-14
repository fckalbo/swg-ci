#!/usr/bin/env bash
# Remove a file that shadows the sidecar/app/routes/ package.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
rm -f "${ROOT}/sidecar/app/routes.py"
echo "OK: removed stray sidecar/app/routes.py (if present)"

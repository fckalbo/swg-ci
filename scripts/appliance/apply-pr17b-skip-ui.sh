#!/usr/bin/env bash
# ForceCommand-safe wrapper: apply PR17b without admin-ui rebuild.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
PR17B_SKIP_ADMIN_UI=1 exec ./scripts/appliance/apply-pr17b-ai-usage.sh

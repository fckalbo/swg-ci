#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export APPLY_F_ENABLE_FF=0
exec "${ROOT}/scripts/appliance/apply-f-auditor-polish.sh"

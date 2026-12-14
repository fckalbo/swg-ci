#!/usr/bin/env bash
# ForceCommand-safe wrapper: enable FF_EMAIL_LINK_EMITTER then apply-pr25.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export APPLY_PR25_ENABLE_FF=1
exec ./scripts/appliance/apply-pr25-email-emitter.sh

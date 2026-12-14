#!/usr/bin/env bash
# ForceCommand-friendly wrapper for Endpoint DLP acceptance smoke (live :8010).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Default SystemsAgent path on appliance (env prefix not allowed by ForceCommand).
export SWG_SYSTEMSAGENT="${SWG_SYSTEMSAGENT:-${HOME}/SystemsAgent}"
chmod +x "${ROOT}/scripts/pilot/endpoint-dlp-acceptance-smoke.sh"
exec "${ROOT}/scripts/pilot/endpoint-dlp-acceptance-smoke.sh" "$@"

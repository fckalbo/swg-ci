#!/usr/bin/env bash
# ForceCommand-safe: prefer prebuilt dist push (npm registry often unreachable on appliance).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec "${ROOT}/scripts/appliance/apply-admin-ui-dist.sh"

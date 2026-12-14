#!/usr/bin/env bash
# Alias for merge-77 verify name → PR19 Directory identity.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec "${ROOT}/scripts/appliance/verify-pr19-directory-identity.sh" "$@"

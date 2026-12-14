#!/usr/bin/env bash
# Legacy entrypoint — delegates to Phase 2 mgmt bootstrap (DHCP + link-local fallback).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec "${ROOT}/scripts/runtime/appliance-bootstrap-network.sh"

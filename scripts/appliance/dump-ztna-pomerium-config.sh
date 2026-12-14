#!/usr/bin/env bash
# ForceCommand-safe: print live Pomerium config (docker volume may be root-owned).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
docker run --rm -v "${ROOT}/data/pomerium:/out:ro" alpine cat /out/config.yaml

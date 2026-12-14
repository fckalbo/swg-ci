#!/usr/bin/env bash
# ForceCommand-safe: tail Pomerium logs.
set -euo pipefail
docker logs --tail "${1:-80}" swg-project-pomerium-1

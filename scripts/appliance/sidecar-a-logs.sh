#!/usr/bin/env bash
set -euo pipefail
docker logs --since 20m swg-project-sidecar-a-1 2>&1 | tail -n 200

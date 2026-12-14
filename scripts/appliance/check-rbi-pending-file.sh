#!/usr/bin/env bash
set -euo pipefail
docker exec swg-project-sidecar-a-1 sh -c 'test -f /app/app/rbi_pending.py && echo RBI_PENDING_IN_IMAGE=yes || echo RBI_PENDING_IN_IMAGE=no; python3 -c "from app.pilot.desired_state import _merge_management_bypass; from app import config; print(\"bypass\", _merge_management_bypass([]))"'

#!/usr/bin/env bash
# Wrapper for scripts/appliance/test-lab-pipeline.py
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PY="${SWG_PIPELINE_PYTHON:-python3}"
if [[ -x /tmp/winrm-venv/bin/python ]]; then
  PY="/tmp/winrm-venv/bin/python"
fi
exec "$PY" "$ROOT/scripts/appliance/test-lab-pipeline.py" "$@"

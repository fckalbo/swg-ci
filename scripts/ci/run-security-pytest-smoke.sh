#!/usr/bin/env bash
# One-shot security pytest smoke (alone). Run inside a container that already has sidecar deps.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONPATH="${PYTHONPATH:-$(pwd)}"
export LAZY_MILVUS_INIT="${LAZY_MILVUS_INIT:-true}"
PY=python3
command -v python3 >/dev/null || PY=python
"$PY" -m pip install -q pytest pytest-asyncio httpx 'PyJWT>=2.8' cryptography
"$PY" -m pytest \
  sidecar/tests/test_jwt_audience_separation.py \
  sidecar/tests/test_integrations_routes.py \
  sidecar/tests/test_logs_api.py::test_logs_query_forbidden_without_role \
  sidecar/tests/test_logs_api.py::test_logs_delete_superadmin \
  sidecar/tests/test_logs_api.py::test_logs_acknowledge_inserts \
  -q -o addopts= -m "not integration" --tb=short

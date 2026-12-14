#!/usr/bin/env bash
# Full non-integration sidecar pytest (CI-green check). Container must have deps.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONPATH="${PYTHONPATH:-$(pwd)}"
export LAZY_MILVUS_INIT="${LAZY_MILVUS_INIT:-true}"
unset PROMETHEUS_MULTIPROC_DIR || true
PY=python3
command -v python3 >/dev/null || PY=python
"$PY" -m pip install -q pytest pytest-asyncio pytest-cov httpx 'PyJWT>=2.8' cryptography
"$PY" -m pytest sidecar/tests -q -o addopts= -m "not integration" --tb=line

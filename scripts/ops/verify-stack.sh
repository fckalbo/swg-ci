#!/usr/bin/env bash
# One-shot smoke: validate HA compose, probe HTTP health endpoints, run sidecar tests, build admin-ui.
# Requires: docker, curl, Python 3 + sidecar dev deps, Node/npm for admin-ui.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "== 1/4 docker compose (HA) config =="
PROJECT="${COMPOSE_PROJECT_NAME:-swg-project}"
docker compose -p "$PROJECT" -f docker-compose.yml --profile ha config --quiet
echo "OK"

echo ""
echo "== 2/4 HTTP health sweep =="
bash "$ROOT/scripts/ops/health-check.sh"

echo ""
echo "== 3/4 sidecar pytest (no coverage, faster) =="
# Override repo pytest.ini addopts so this script stays quick in dev.
PYTEST_ADDOPTS="" python -m pytest sidecar/tests -q --no-cov

echo ""
echo "== 4/4 admin-ui production build =="
(cd "$ROOT/admin-ui" && npm run build)

echo ""
echo "All verify-stack steps completed successfully."

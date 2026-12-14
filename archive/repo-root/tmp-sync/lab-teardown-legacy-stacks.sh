#!/usr/bin/env bash
# Remove duplicate dev/test stacks — lab appliance uses Phase 9 HA only (:80 / :8010).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> Stop eval stack (swg-project-eval)"
docker compose -p swg-project-eval -f docker-compose.yml -f docker-compose.eval.yml --profile single down --remove-orphans 2>/dev/null || true

echo "==> Stop legacy compose projects"
docker compose -p swg-project-staging down --remove-orphans 2>/dev/null || true
docker compose -p swg-project-test down --remove-orphans 2>/dev/null || true

echo "==> Stop removed test lane on primary project (sidecar-test / envoy-test)"
for c in swg-project-sidecar-test-1 swg-project-envoy-test-1; do
  docker rm -f "$c" 2>/dev/null || true
done

echo "OK: legacy stacks torn down — use HA proxy :80 and sidecar-a :8010 only"

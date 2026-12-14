#!/usr/bin/env bash
# Remove duplicate dev/test stacks — lab appliance uses Phase 9 HA only (:80 / :8010).
# F-134: compose failures are reported and make this script exit non-zero (never silenced).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

failed=0

run_compose() {
  local desc="$1" rc
  shift
  echo "==> ${desc}"
  set +e
  "$@"
  rc=$?
  set -e
  if [[ "${rc}" -ne 0 ]]; then
    echo "ERROR: ${desc} failed (compose exit ${rc})" >&2
    failed=1
  fi
}

run_rm() {
  local c="$1" rc
  set +e
  docker rm -f "$c" >/dev/null 2>&1
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    echo "removed container ${c}"
    return 0
  fi
  # Missing container is fine; an unreachable Docker daemon is not.
  if docker info >/dev/null 2>&1; then
    echo "skip missing container ${c}"
  else
    echo "ERROR: docker rm -f ${c} failed (rc=${rc}) and docker is unreachable" >&2
    failed=1
  fi
}

run_compose "Stop eval stack (swg-project-eval)" \
  docker compose -p swg-project-eval -f docker-compose.yml -f compose/archive/docker-compose.eval.yml --profile single down --remove-orphans

run_compose "Stop legacy compose project swg-project-staging" \
  docker compose -p swg-project-staging down --remove-orphans

run_compose "Stop legacy compose project swg-project-test" \
  docker compose -p swg-project-test down --remove-orphans

echo "==> Stop removed test lane on primary project (sidecar-test / envoy-test)"
for c in swg-project-sidecar-test-1 swg-project-envoy-test-1 swg-project-mongodb-1; do
  run_rm "$c"
done

run_compose "Stop legacy single-node mongodb (ha-redundant uses mongo-rs-*)" \
  docker compose -p swg-project -f docker-compose.yml stop mongodb
run_rm swg-project-mongodb-1

if [[ "${failed}" -ne 0 ]]; then
  echo "ERROR: lab teardown finished with compose/docker failures" >&2
  exit 1
fi

echo "OK: legacy stacks torn down — use HA proxy :80 and sidecar-a :8010 only"

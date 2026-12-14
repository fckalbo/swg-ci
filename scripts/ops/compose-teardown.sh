#!/usr/bin/env bash
# Tear down the unified compose project (single + HA profiles) so switching modes
# does not leave containers, ports, or orphan warnings.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# Match Docker Compose default project name (directory basename) so `down` always
# targets the same project as `docker compose ls` from this repo.
PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$ROOT")}"

echo "==> docker compose -p ${PROJECT} --profile single --profile ha --profile ha-sp --profile ha-redundant down --remove-orphans"
docker compose -p "$PROJECT" -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml \
  --profile single --profile ha --profile ha-sp --profile ha-redundant down --remove-orphans 2>/dev/null \
  || docker compose -p "$PROJECT" -f docker-compose.yml --profile single --profile ha --profile ha-sp down --remove-orphans

echo "Done. Start one mode only, e.g.:"
echo "  docker compose -p ${PROJECT} --profile single up -d"
echo "  docker compose -p ${PROJECT} --profile ha --profile ha-sp up -d"
echo "  docker compose -p ${PROJECT} -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml --profile ha --profile ha-redundant up -d"

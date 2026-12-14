#!/usr/bin/env bash
# Canonical HA compose -f order (deploy-lab-appliance-ha.sh). Lab overlay last.
# shellcheck disable=SC2034
HA_COMPOSE_FILES=(
  docker-compose.yml
  docker-compose.no-gpu.local.yml
  docker-compose.stabilization.yml
  compose/archive/docker-compose.email.yml
  compose/archive/docker-compose.ha-data.yml
  docker-compose.lab-appliance.yml
)

ha_compose_cmd() {
  local root="${1:-.}"
  local cmd="docker compose -p swg-project"
  local f
  for f in "${HA_COMPOSE_FILES[@]}"; do
    cmd+=" -f ${root}/${f}"
  done
  cmd+=" --profile appliance --profile ha --profile ha-redundant --profile email"
  printf '%s' "$cmd"
}

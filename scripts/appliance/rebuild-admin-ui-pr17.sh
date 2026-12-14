#!/usr/bin/env bash
set -euo pipefail
cd /home/swg/swg-project
echo "==> build admin-ui"
docker compose -p swg-project \
  -f docker-compose.yml \
  -f docker-compose.no-gpu.local.yml \
  -f docker-compose.stabilization.yml \
  -f compose/archive/docker-compose.email.yml \
  -f compose/archive/docker-compose.ha-data.yml \
  -f docker-compose.lab-appliance.yml \
  --profile appliance --profile ha --profile ha-redundant --profile email \
  build admin-ui
echo "==> up admin-ui"
docker compose -p swg-project \
  -f docker-compose.yml \
  -f docker-compose.no-gpu.local.yml \
  -f docker-compose.stabilization.yml \
  -f compose/archive/docker-compose.email.yml \
  -f compose/archive/docker-compose.ha-data.yml \
  -f docker-compose.lab-appliance.yml \
  --profile appliance --profile ha --profile ha-redundant --profile email \
  up -d --no-deps admin-ui
echo PASS rebuild-admin-ui

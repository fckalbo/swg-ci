#!/usr/bin/env bash
set -euo pipefail
echo "==> TRUST_PROXY / TRUSTED_PROXY"
for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1; do
  docker exec "$c" sh -c 'echo -n "$HOSTNAME "; echo -n "TRUST_PROXY_CLIENT_IP=$TRUST_PROXY_CLIENT_IP "; echo "TRUSTED_PROXY_IPS=$TRUSTED_PROXY_IPS"'
done
echo "==> redis pending keys"
docker exec swg-project-redis-master-1 redis-cli KEYS 'swg:rbi:pending:*'
for k in $(docker exec swg-project-redis-master-1 redis-cli KEYS 'swg:rbi:pending:*'); do
  echo "KEY=$k"
  docker exec swg-project-redis-master-1 redis-cli GET "$k"
done
echo "==> device last_ip for win11 device"
docker exec swg-project-mongo-1 mongosh --quiet --eval 'db.getSiblingDB("swg").devices.find({device_id:"a4fe98f7-65a3-4e8d-a1b0-9f0bb97c7439"},{device_id:1,last_ip:1,client_ip:1,telemetry:1,updated_at:1,last_seen:1}).toArray()' 2>/dev/null \
  || docker exec swg-project-mongo-1 mongo --quiet --eval 'db.getSiblingDB("swg").devices.find({device_id:"a4fe98f7-65a3-4e8d-a1b0-9f0bb97c7439"}).toArray()' 2>/dev/null || true

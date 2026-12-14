#!/bin/sh
set -eu
NS="${POD_NAMESPACE:-ai-swg}"
PRIMARY="redis-0.redis-headless.${NS}.svc.cluster.local"
INDEX="${HOSTNAME##*-}"
if [ "${INDEX}" = "0" ]; then
  exec redis-server --dir /data --save '' --appendonly no
fi
until redis-cli -h "${PRIMARY}" ping 2>/dev/null | grep -q PONG; do
  sleep 2
done
exec redis-server --dir /data --save '' --appendonly no --replicaof "${PRIMARY}" 6379

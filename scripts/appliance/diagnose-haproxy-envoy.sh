#!/usr/bin/env bash
set -euo pipefail
echo "== containers"
docker ps | grep -E 'haproxy|envoy' || true
echo "== haproxy resolve"
docker exec swg-project-haproxy-1 sh -c 'getent hosts envoy-a; getent hosts envoy-b; getent hosts sidecar-a' || true
echo "== haproxy nc"
docker exec swg-project-haproxy-1 sh -c 'command -v nc; nc -zv envoy-a 80; nc -zv envoy-a 443; nc -zv sidecar-a 8000' || true
echo "== curl proxy :80"
curl -sv --max-time 5 -x http://192.168.122.79:80 http://example.com/ -o /dev/null || true
echo "== last logs"
docker logs --tail 15 swg-project-haproxy-1 || true

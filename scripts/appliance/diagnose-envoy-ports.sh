#!/usr/bin/env bash
set -euo pipefail
echo "== envoy listen"
docker exec swg-project-envoy-a-1 sh -c 'ss -lnt || netstat -lnt || cat /proc/net/tcp' | head -40
echo "== sidecar to envoy-a:80"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
import socket
for host, port in [("envoy-a",80),("envoy-a",443),("envoy-a",10000),("172.18.0.4",80)]:
    s=socket.socket(); s.settimeout(2)
    try:
        s.connect((host,port)); print("open", host, port)
    except Exception as e:
        print("fail", host, port, type(e).__name__, e)
    finally:
        s.close()
PY
echo "== haproxy /dev/tcp"
docker exec swg-project-haproxy-1 sh -c 'for p in 80 443 10000; do echo -n "envoy-a:$p "; (echo >/dev/tcp/envoy-a/$p) >/dev/null 2>&1 && echo open || echo fail; done'
echo "== inspect haproxy nets"
docker inspect swg-project-haproxy-1 --format '{{json .NetworkSettings.Networks}}'
echo
echo "== inspect envoy nets"
docker inspect swg-project-envoy-a-1 --format '{{json .NetworkSettings.Networks}}'
echo

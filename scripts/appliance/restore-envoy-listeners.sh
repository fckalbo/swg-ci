#!/usr/bin/env bash
set -euo pipefail
echo "== envoy admin listeners"
curl -sf --max-time 3 http://127.0.0.1:9901/listeners || true
echo
echo "== envoy ready"
curl -sf --max-time 3 http://127.0.0.1:9901/ready || true
echo
echo "== envoy log tail"
docker logs --tail 40 swg-project-envoy-a-1 2>&1 | tail -40
echo "== restart envoy-a/b to rebind 80/443"
docker restart swg-project-envoy-a-1 swg-project-envoy-b-1
sleep 5
echo "== ready after restart"
curl -sf --max-time 5 http://127.0.0.1:9901/ready || true
echo
python3 - <<'PY'
import subprocess
raw = subprocess.check_output(["docker","exec","swg-project-envoy-a-1","cat","/proc/net/tcp"], text=True)
print("LISTEN:")
for line in raw.splitlines()[1:]:
    p=line.split()
    if len(p)<4 or p[3]!="0A":
        continue
    iph,porth=p[1].split(":")
    ip=".".join(str(b) for b in reversed(bytes.fromhex(iph)))
    print(f"  {ip}:{int(porth,16)}")
PY
echo "== haproxy logs after envoy restart"
sleep 6
docker logs --tail 12 swg-project-haproxy-1
echo "== proxy :80"
curl -sv --max-time 8 -x http://192.168.122.79:80 http://example.com/ -o /dev/null || true

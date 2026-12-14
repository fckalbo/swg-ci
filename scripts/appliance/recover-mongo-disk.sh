#!/usr/bin/env bash
set -euo pipefail
cd /home/swg/swg-project
echo "== df =="
df -h / | tail -1
echo "== restart mongo-rs =="
docker restart swg-project-mongo-rs-0-1 swg-project-mongo-rs-1-1 swg-project-mongo-rs-2-1
for i in $(seq 1 24); do
  st0=$(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' swg-project-mongo-rs-0-1)
  st1=$(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' swg-project-mongo-rs-1-1)
  st2=$(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' swg-project-mongo-rs-2-1)
  echo "try $i: 0=$st0 1=$st1 2=$st2"
  if [[ "$st0" == "running exit=0" && "$st1" == "running exit=0" && "$st2" == "running exit=0" ]]; then
    echo "mongo members running"
    break
  fi
  # if still restarting with 139, keep waiting a bit more after disk free
  sleep 5
done
docker ps -a --filter name=mongo-rs --format '{{.Names}}\t{{.Status}}'
echo "== sidecar health =="
curl -sS -m5 http://127.0.0.1:8010/health || true
echo

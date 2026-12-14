#!/usr/bin/env bash
# Lab: bounce envoy-a/b to clear Proxy-Wasm SharedData L2 verdict cache.
set -euo pipefail
cd /home/swg/swg-project
docker restart swg-project-envoy-a-1 swg-project-envoy-b-1
sleep 3
./scripts/appliance/repair-dataplane-envoy-proxy.sh
echo RESTART_ENVOYS_CLEAR_L2_DONE

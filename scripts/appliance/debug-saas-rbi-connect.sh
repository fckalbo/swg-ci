#!/usr/bin/env bash
set -euo pipefail
docker exec -i swg-project-sidecar-a-1 python3 - <<'PY'
# Print exact lines 515-535 from disk and from imported module source
import inspect, linecache
from app.policy import service as s
src = inspect.getsource(s.PolicyService.evaluate_preamble)
# find saas and connect
for i,line in enumerate(src.splitlines(),1):
  if "saas_rbi" in line or "CONNECT" in line and "method" in line or "connect_tunnel" in line:
    print(f"{i}: {line}")
print("--- disk 515-535 ---")
lines=open("/app/app/policy/service.py").read().splitlines()
for n in range(514,536):
  print(f"{n+1}: {lines[n]}")
PY
# Restart sidecar-a workers by recreate-e1 + recreate b/c/d with env

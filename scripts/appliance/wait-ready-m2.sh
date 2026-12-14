#!/usr/bin/env bash
# ForceCommand-safe: wait until sidecar /ready is 200.
set -euo pipefail
for i in $(seq 1 60); do
  code="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
  echo "try ${i}: /ready => ${code}"
  if [[ "${code}" == "200" ]]; then
    exit 0
  fi
  sleep 2
done
echo "FAIL: /ready never 200"
exit 1

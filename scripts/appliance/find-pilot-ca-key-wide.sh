#!/usr/bin/env bash
set -euo pipefail
echo "== find ca.key under /home/swg"
find /home/swg -name 'ca.key' -o -name '*pilot*ca*.key' -o -name '*Pilot*CA*.key' 2>/dev/null | head -50
echo "== docker cert-rotator keys"
docker exec swg-project-cert-rotator-1 sh -c 'ls -l /certs/ca.key /certs/*.key 2>/dev/null; ls -l /app 2>/dev/null | head' || true
echo "== lab-secrets"
find /home/swg/lab-secrets /home/swg/secrets -type f 2>/dev/null | head -20 || true

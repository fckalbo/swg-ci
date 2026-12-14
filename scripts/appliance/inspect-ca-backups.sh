#!/usr/bin/env bash
# Subjects/fingerprints of CA PEMs on the certs volume. No private key dump.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
docker exec -u 0 swg-project-cert-rotator-1 sh -c '
  for f in /certs/ca.crt /certs/ca.crt.bak /certs/goblin-ca.crt; do
    if [ -f "$f" ]; then
      echo "== $f"
      openssl x509 -in "$f" -noout -subject -issuer -fingerprint -sha256
    fi
  done
  echo "== certs.bak dirs"
  ls -la /certs/../certs.bak.* 2>/dev/null | head -40 || true
  echo "== certs.bak files"
  find /home/swg/swg-project -maxdepth 2 -name "certs.bak*" 2>/dev/null | head
  find /home/swg/swg-project/certs.bak.1792699270 -type f 2>/dev/null | head -40
'
echo "== host bak listing"
ls -la "${ROOT}/certs.bak.1792699270" 2>/dev/null | head -40 || true
find "${ROOT}" -maxdepth 1 -name "certs.bak*" -print 2>/dev/null

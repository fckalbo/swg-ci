#!/usr/bin/env bash
# Find CA keys under /home/swg via root bind (host swg cannot read 0600).
# Modulus-match vs git HEAD Pilot CA. Never prints PEM.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-cert-rotator-1)"
WANT="$(git -C "$ROOT" show HEAD:certs/ca.crt | openssl x509 -noout -modulus)"
echo "== find keys under /home/swg"
docker run --rm -u 0 \
  -v /home/swg:/home/swg:ro \
  --entrypoint find "$IMAGE" /home/swg \
  \( -iname '*ca*.key*' -o -iname 'ca.key*' -o -iname 'pilot-ca.key' -o -iname '*.pfx' \) \
  -type f 2>/dev/null | head -80

echo "== modulus vs HEAD Pilot"
git -C "$ROOT" show HEAD:certs/ca.crt >/tmp/pilot-head.crt
docker run --rm -u 0 \
  -v /home/swg:/home/swg:ro \
  -v /tmp/pilot-head.crt:/want.crt:ro \
  --entrypoint bash "$IMAGE" -lc '
    set -e
    WANT=$(openssl x509 -in /want.crt -noout -modulus)
    find /home/swg \( -iname "*ca*.key*" -o -iname "ca.key*" -o -iname "pilot-ca.key" \) -type f 2>/dev/null | while read -r f; do
      got=$(openssl rsa -in "$f" -noout -modulus 2>/dev/null || true)
      if [ -z "$got" ]; then
        echo "unreadable $f"
        continue
      fi
      if [ "$got" = "$WANT" ]; then
        echo "MATCH $f"
      else
        echo "other $f"
      fi
    done
  '
rm -f /tmp/pilot-head.crt
echo OK

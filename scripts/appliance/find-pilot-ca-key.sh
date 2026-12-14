#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
WANT="$(openssl x509 -in /tmp/pilot-ca-head.crt -noout -modulus 2>/dev/null || git -C "$ROOT" show HEAD:certs/ca.crt | openssl x509 -noout -modulus)"
echo "WANT $WANT"
while IFS= read -r -d '' f; do
  got="$(docker run --rm -u 0 -v "$ROOT:/src:ro" --entrypoint openssl "$IMAGE" rsa -in "/src/${f#$ROOT/}" -noout -modulus 2>/dev/null || true)"
  if [[ -n "$got" ]]; then
    if [[ "$got" == "$WANT" ]]; then
      echo "MATCH $f"
    else
      echo "other $f"
    fi
  fi
done < <(find "$ROOT/certs" -name '*.key' -print0)

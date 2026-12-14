#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
git show HEAD:certs/ca.crt > /tmp/pilot-ca-head.crt
echo "== live ca.crt"
openssl x509 -in certs/ca.crt -noout -subject -modulus | head -2
echo "== HEAD ca.crt"
openssl x509 -in /tmp/pilot-ca-head.crt -noout -subject -modulus | head -2
echo "== live ca.key via docker"
docker run --rm -u 0 -v "${ROOT}/certs:/certs:ro" --entrypoint openssl "${IMAGE}" rsa -in /certs/ca.key -noout -modulus | head -1
echo "== live ca.crt modulus via docker"
docker run --rm -u 0 -v "${ROOT}/certs:/certs:ro" --entrypoint openssl "${IMAGE}" x509 -in /certs/ca.crt -noout -modulus | head -1

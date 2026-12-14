#!/usr/bin/env bash
# Copy live intercept CA pair to lab-secrets (not git). Root-owned ca.key via docker.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SECRETS="${SWG_LAB_SECRETS:-${HOME}/lab-secrets}"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-cert-rotator-1)"
mkdir -p "$SECRETS"
chmod 700 "$SECRETS" || true
docker run --rm -u 0 \
  -v "${ROOT}/certs:/certs:ro" \
  -v "${SECRETS}:/secrets" \
  --entrypoint bash "$IMAGE" -lc '
    set -euo pipefail
    cp /certs/ca.crt /secrets/live-intercept-ca.crt
    cp /certs/ca.key /secrets/live-intercept-ca.key
    chmod 644 /secrets/live-intercept-ca.crt
    chmod 600 /secrets/live-intercept-ca.key
  '
openssl x509 -in "${SECRETS}/live-intercept-ca.crt" -noout -subject -fingerprint -sha256
echo "OK: ${SECRETS}/live-intercept-ca.key"

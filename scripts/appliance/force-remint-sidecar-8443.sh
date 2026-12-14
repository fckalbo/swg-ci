#!/usr/bin/env bash
# Force remint HAProxy :8443 leaf from live CA. HTTP :8010 stays.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_FORCE_SIDECAR_8443_CERT=1
chmod +x "${ROOT}/scripts/appliance/ensure-sidecar-8443-cert.sh"
"${ROOT}/scripts/appliance/ensure-sidecar-8443-cert.sh"
openssl x509 -in "${ROOT}/certs/sidecar-8443.pem" -out /tmp/sidecar-8443.crt
openssl verify -CAfile "${ROOT}/certs/ca.crt" /tmp/sidecar-8443.crt
chmod +x "${ROOT}/scripts/appliance/recreate-haproxy-sidecar-tls.sh"
"${ROOT}/scripts/appliance/recreate-haproxy-sidecar-tls.sh"

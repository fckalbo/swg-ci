#!/usr/bin/env bash
# Compare certs/ca.key.bak modulus to live Test CA, HEAD Pilot, and extra PEM.
# Never prints the key.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-cert-rotator-1)"
KEY="${ROOT}/certs/ca.key.bak"
[[ -f "$KEY" ]] || { echo "absent ca.key.bak"; exit 2; }
GOT="$(docker run --rm -u 0 -v "${KEY}:/k:ro" --entrypoint openssl "$IMAGE" rsa -in /k -noout -modulus)"
match() {
  local pem="$1" label="$2"
  [[ -f "$pem" ]] || { echo "absent-pem ${label}"; return 0; }
  local want
  want="$(openssl x509 -in "$pem" -noout -modulus)"
  local sub
  sub="$(openssl x509 -in "$pem" -noout -subject -nameopt RFC2253)"
  if [[ "$GOT" == "$want" ]]; then
    echo "MATCH ${label} ${sub}"
  else
    echo "other ${label} ${sub}"
  fi
}
match "${ROOT}/certs/ca.crt" "live-test-ca"
git -C "$ROOT" show HEAD:certs/ca.crt >/tmp/pilot-head.crt
match /tmp/pilot-head.crt "git-HEAD-pilot"
OLD="${SWG_OLD_PILOT_CRT:-${HOME}/lab-secrets/hypervisor-ca.crt.bak}"
if [[ -f "$OLD" ]]; then
  match "$OLD" "hypervisor-ca.crt.bak"
fi
rm -f /tmp/pilot-head.crt

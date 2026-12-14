#!/usr/bin/env bash
# Self-signed TLS for lab-origin HTTPS CONNECT tests.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/certs"
openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
  -keyout "$DIR/certs/origin.key" \
  -out "$DIR/certs/origin.crt" \
  -subj "/CN=controlled.lab"
echo "Wrote $DIR/certs/origin.{crt,key}"

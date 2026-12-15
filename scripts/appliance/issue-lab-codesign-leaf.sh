#!/usr/bin/env bash
# Issue a code-signing leaf from the appliance/control-plane CA only
# (AI-SWG Pilot CA legacy, or Amastan Appliance CA after W4-CA). PFX stays off git.
# Never uses the interception (TLS bump) CA. Never overwrites live certs/ca.key.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SECRETS="${SWG_LAB_SECRETS:-${HOME}/lab-secrets}"
PFX="${SWG_CODESIGN_PFX:-${SECRETS}/swg-codesign.pfx}"
PASS_FILE="${SWG_CODESIGN_PASS_FILE:-${SECRETS}/swg-codesign.pass}"
LEAF_CRT="${ROOT}/certs/codesign-leaf.crt"
CA_CRT="${SWG_CODESIGN_CA_CRT:-${SECRETS}/pilot-ca.crt}"
CA_KEY="${SWG_CODESIGN_CA_KEY:-${SECRETS}/pilot-ca.key}"

issuer_cn() {
  openssl x509 -in "$1" -noout -subject -nameopt RFC2253 2>/dev/null \
    | sed -n 's/.*CN=\([^,]*\).*/\1/p'
}

allowed_codesign_issuer() {
  case "$1" in
    "AI-SWG Pilot CA"|"Amastan Appliance CA") return 0 ;;
    *) return 1 ;;
  esac
}

if [[ ! -s "$CA_CRT" || ! -s "$CA_KEY" ]]; then
  echo "FAIL: appliance CA pair missing (${CA_CRT} / ${CA_KEY}). Interception CA is not used for codesign." >&2
  exit 2
fi

CN="$(issuer_cn "$CA_CRT")"
if ! allowed_codesign_issuer "$CN"; then
  echo "FAIL: refuse non-appliance codesign (issuer CN=${CN})" >&2
  exit 2
fi

mkdir -p "$SECRETS"
chmod 700 "$SECRETS" || true

if [[ "${SWG_FORCE_CODESIGN_LEAF:-0}" != "1" && -s "$PFX" && -s "$LEAF_CRT" ]]; then
  LEAF_ISSUER="$(openssl x509 -in "$LEAF_CRT" -noout -issuer -nameopt RFC2253 || true)"
  if [[ "$LEAF_ISSUER" == *"CN=AI-SWG Pilot CA"* || "$LEAF_ISSUER" == *"CN=Amastan Appliance CA"* ]]; then
    echo "OK: reuse ${PFX} and ${LEAF_CRT} (appliance issuer)"
    openssl x509 -in "$LEAF_CRT" -noout -subject -issuer -ext extendedKeyUsage || true
    exit 0
  fi
  echo "WARN: existing leaf is not appliance-issued; re-issue required"
fi

if [[ ! -s "$PASS_FILE" ]]; then
  python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$PASS_FILE"
  chmod 600 "$PASS_FILE"
fi

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
docker run --rm -i -u 0 \
  -v "${CA_CRT}:/ca.crt:ro" \
  -v "${CA_KEY}:/ca.key:ro" \
  -v "${ROOT}/certs:/certs" \
  -v "${SECRETS}:/secrets" \
  -v "${ROOT}/scripts/runtime/certmgmt/crypto.py:/crypto.py:ro" \
  --entrypoint python3 \
  "${IMAGE}" - <<'PY'
import importlib.util
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

spec = importlib.util.spec_from_file_location("crypto", "/crypto.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
leaf_pem, key_pem = mod.issue_codesign_leaf_pem("/ca.crt", "/ca.key")
Path("/certs/codesign-leaf.crt").write_text(leaf_pem, encoding="utf-8")
cert = x509.load_pem_x509_certificate(leaf_pem.encode("utf-8"))
key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
ca = x509.load_pem_x509_certificate(Path("/ca.crt").read_bytes())
password = Path("/secrets/swg-codesign.pass").read_text(encoding="utf-8").strip().encode("utf-8")
blob = pkcs12.serialize_key_and_certificates(
    name=b"AI-SWG Lab Code Signing",
    key=key,
    cert=cert,
    cas=[ca],
    encryption_algorithm=serialization.BestAvailableEncryption(password),
)
Path("/secrets/swg-codesign.pfx").write_bytes(blob)
print("issued /certs/codesign-leaf.crt")
print("pfx /secrets/swg-codesign.pfx")
PY
chmod 600 "$PFX" || true
chmod 644 "$LEAF_CRT" || true
openssl x509 -in "$LEAF_CRT" -noout -subject -issuer -ext extendedKeyUsage
echo "OK: lab code-signing leaf from appliance CA (TrustedPublisher only — not a new Root)"

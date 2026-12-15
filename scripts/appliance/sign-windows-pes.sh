#!/usr/bin/env bash
# Sign the three agent PEs with an appliance-CA code-signing PFX
# (AI-SWG Pilot CA legacy, or Amastan Appliance CA after W4-CA).
# Timestamps with a free public TSA (default DigiCert) so signatures stay valid
# after the signing leaf expires. Override with SWG_CODESIGN_TIMESTAMP_URL= or
# set SWG_CODESIGN_TIMESTAMP_URL= to empty to skip (offline lab).
# Refuses interception / Browser GUI Test CA issuers. Force re-sign unless
# SWG_SKIP_IF_PILOT=1 and the existing Authenticode blob already names the leaf.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
PFX="${SWG_CODESIGN_PFX:-${HOME}/lab-secrets/swg-codesign.pfx}"
PASS_FILE="${SWG_CODESIGN_PASS_FILE:-${HOME}/lab-secrets/swg-codesign.pass}"
# Empty string disables; unset uses DigiCert. RFC 3161 URL for osslsigncode -ts.
TS_URL="${SWG_CODESIGN_TIMESTAMP_URL-http://timestamp.digicert.com}"
LEAF_CRT="${ROOT}/certs/codesign-leaf.crt"
[[ -s "$PFX" && -s "$PASS_FILE" ]] || { echo "FAIL: missing PFX ${PFX}" >&2; exit 1; }
[[ -s "$LEAF_CRT" ]] || { echo "FAIL: missing ${LEAF_CRT}" >&2; exit 1; }
ISSUER="$(openssl x509 -in "$LEAF_CRT" -noout -issuer -nameopt RFC2253)"
if [[ "$ISSUER" != *"CN=AI-SWG Pilot CA"* && "$ISSUER" != *"CN=Amastan Appliance CA"* ]]; then
  echo "FAIL: refuse non-appliance signing (${ISSUER})" >&2
  exit 2
fi
for f in SWG-Agent.exe SWG-Agent-Service.exe SWG-Agent-CLI.exe; do
  [[ -f "${ROOT}/bin/${f}" ]] || { echo "FAIL: missing ${ROOT}/bin/${f}" >&2; exit 1; }
done
TS_ARGS=()
if [[ -n "${TS_URL}" ]]; then
  TS_ARGS=(-ts "${TS_URL}")
  echo "==> Authenticode timestamp: ${TS_URL}"
else
  echo "==> Authenticode timestamp skipped (SWG_CODESIGN_TIMESTAMP_URL empty)"
fi
if command -v osslsigncode >/dev/null 2>&1; then
  PASS="$(cat "$PASS_FILE")"
  for f in SWG-Agent.exe SWG-Agent-Service.exe SWG-Agent-CLI.exe; do
    if osslsigncode remove-signature -in "${ROOT}/bin/${f}" -out "${ROOT}/bin/${f}.unsigned" 2>/dev/null; then
      mv "${ROOT}/bin/${f}.unsigned" "${ROOT}/bin/${f}"
    else
      rm -f "${ROOT}/bin/${f}.unsigned"
    fi
    osslsigncode sign -pkcs12 "$PFX" -pass "$PASS" -n "AI-SWG Lab Agent" -h sha256 \
      "${TS_ARGS[@]}" \
      -in "${ROOT}/bin/${f}" -out "${ROOT}/bin/${f}.signed"
    mv "${ROOT}/bin/${f}.signed" "${ROOT}/bin/${f}"
    echo "signed $f"
  done
  exit 0
fi
echo "==> osslsigncode via debian container (one shot)"
docker run --rm \
  -e "TS_URL=${TS_URL}" \
  -v "${ROOT}/bin:/work" \
  -v "${PFX}:/sign.pfx:ro" \
  -v "${PASS_FILE}:/sign.pass:ro" \
  debian:bookworm-slim bash -lc '
    set -euo pipefail
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq osslsigncode
    PASS=$(cat /sign.pass)
    TS_ARGS=()
    if [[ -n "${TS_URL:-}" ]]; then TS_ARGS=(-ts "${TS_URL}"); fi
    for f in SWG-Agent.exe SWG-Agent-Service.exe SWG-Agent-CLI.exe; do
      if osslsigncode remove-signature -in "/work/$f" -out "/work/$f.unsigned" 2>/dev/null; then
        mv "/work/$f.unsigned" "/work/$f"
      else
        rm -f "/work/$f.unsigned"
      fi
      osslsigncode sign -pkcs12 /sign.pfx -pass "$PASS" -n "AI-SWG Lab Agent" -h sha256 \
        "${TS_ARGS[@]}" \
        -in "/work/$f" -out "/work/$f.signed"
      mv "/work/$f.signed" "/work/$f"
      echo "signed $f"
    done
  '

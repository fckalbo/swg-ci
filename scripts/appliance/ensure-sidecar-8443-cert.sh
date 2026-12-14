#!/usr/bin/env bash
# Mint or reuse the HAProxy PEM for https://192.168.122.79:8443 (existing CA leaf).
# Does not flip HTTP :8010. Does not add a second root. Private key stays on the box.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
OUT="${ROOT}/certs/sidecar-8443.pem"
CA_CRT="${ROOT}/certs/ca.crt"
CA_KEY="${ROOT}/certs/ca.key"
SERVER_CRT="${ROOT}/certs/server.crt"
SERVER_KEY="${ROOT}/certs/server.key"

if [[ "${SWG_FORCE_SIDECAR_8443_CERT:-0}" != "1" && -s "$OUT" ]]; then
  if openssl x509 -in "$OUT" -noout -checkend 86400 >/dev/null 2>&1; then
    echo "OK: reuse ${OUT}"
    openssl x509 -in "$OUT" -noout -subject -ext subjectAltName || true
    exit 0
  fi
fi

[[ -f "$CA_CRT" ]] || { echo "FAIL: missing ${CA_CRT}" >&2; exit 1; }

used=""
if [[ -r "$SERVER_CRT" && -r "$SERVER_KEY" ]]; then
  if openssl x509 -in "$SERVER_CRT" -noout -text 2>/dev/null | grep -Fq "$DATA_IP"; then
    cat "$SERVER_KEY" "$SERVER_CRT" > "$OUT"
    used="server.crt"
  fi
fi

if [[ -z "$used" ]]; then
  [[ -f "$CA_KEY" ]] || { echo "FAIL: missing ${CA_KEY} (never commit)" >&2; exit 1; }
  IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
  docker run --rm -i -u 0 \
    -v "${ROOT}/certs:/certs" \
    -v "${ROOT}/scripts/runtime/certmgmt/crypto.py:/crypto.py:ro" \
    --entrypoint python3 \
    "${IMAGE}" - <<PY
import importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location("crypto", "/crypto.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
chain, key = mod.issue_leaf_pem(
    "${DATA_IP}",
    "/certs/ca.crt",
    "/certs/ca.key",
    dns_sans=["swg-sidecar.lab"],
    ip_sans=["${DATA_IP}"],
    validity_days=365,
    organization="AI-SWG",
)
Path("/certs/sidecar-8443.pem").write_text(key + chain, encoding="utf-8")
print("minted sidecar leaf for ${DATA_IP}")
PY
  used="pilot-ca-leaf"
fi

chmod 644 "$OUT" || true
echo "OK: ${OUT} source=${used}"
openssl x509 -in "$OUT" -noout -subject -ext subjectAltName

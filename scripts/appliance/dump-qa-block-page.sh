#!/usr/bin/env bash
# ForceCommand-safe: dump live HTTP/CONNECT 403 block-page bytes via data proxy.
# Does not add or remove policy. Usage: dump-qa-block-page.sh <qa-block-*.test> [outdir]
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
DOMAIN="${1:?usage: $0 qa-block-<ts>.test [outdir]}"
case "${DOMAIN}" in
  qa-block-*.test) ;;
  *)
    echo "FAIL: domain must match qa-block-<ts>.test" >&2
    exit 2
    ;;
esac
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${2:-${ROOT}/benchmark-results/block-page-${STAMP}}"
mkdir -p "${OUT}"
PROXY="${PROXY:-http://192.168.122.79:80}"
PROXY_HOST="${PROXY_HOST:-192.168.122.79}"
PROXY_PORT="${PROXY_PORT:-80}"

echo "FACT domain=${DOMAIN} proxy=${PROXY} out=${OUT}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "lab-block-page-dump" --tenant_id global --roles policy_editor,admin \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1 || true)"
if [[ -n "${ADMIN_JWT}" ]]; then
  BL="$(curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=qa-block-" || true)"
  echo "FACT leftover_q_qa-block=$(printf '%s' "${BL}" | tr '\n' ' ' | cut -c1-400)"
fi

HTTP_HDR="${OUT}/http.headers"
HTTP_BODY="${OUT}/http.body.html"
HTTP_META="${OUT}/http.meta"
: >"${HTTP_HDR}"
: >"${HTTP_BODY}"
HTTP_CODE="$(curl -sS -D "${HTTP_HDR}" -o "${HTTP_BODY}" -w '%{http_code}' \
  --connect-timeout 5 --max-time 20 \
  -x "${PROXY}" -H "Host: ${DOMAIN}" "http://${DOMAIN}/" || echo 000)"
echo "http_code=${HTTP_CODE}" >"${HTTP_META}"
echo "FACT http_code=${HTTP_CODE} body_bytes=$(wc -c <"${HTTP_BODY}" | tr -d ' ')"
echo "FACT http_title=$(grep -oE '<title>[^<]*</title>' "${HTTP_BODY}" | head -1 | tr '\n' ' ')"
echo "FACT http_badge=$(grep -oE 'class=\"badge\">[^<]+' "${HTTP_BODY}" | head -1 | tr '\n' ' ')"
echo "FACT http_h1=$(grep -oE '<h1>[^<]*</h1>' "${HTTP_BODY}" | head -1 | tr '\n' ' ')"

CONN_RAW="${OUT}/connect.raw"
python3 - "${PROXY_HOST}" "${PROXY_PORT}" "${DOMAIN}" "${CONN_RAW}" <<'PY'
import socket, sys
proxy_host, proxy_port, domain, out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
buf = b""
status = "error"
try:
    s = socket.create_connection((proxy_host, proxy_port), 8)
    s.settimeout(8)
    s.sendall(f"CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\nConnection: close\r\n\r\n".encode())
    while True:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        if len(buf) > 131072:
            break
    s.close()
    status = "ok"
except Exception as e:
    status = f"error:{e}"
open(out, "wb").write(buf)
first = buf.split(b"\r\n", 1)[0].decode("latin1", "replace") if buf else ""
print(f"FACT connect_status={status} connect_first={first!r} connect_bytes={len(buf)}")
if b"<html" in buf.lower() or b"<h1" in buf.lower() or b"<!doctype" in buf.lower():
    print("FACT connect_has_html=yes")
else:
    print("FACT connect_has_html=no")
PY

HTTPS_HDR="${OUT}/https.headers"
HTTPS_BODY="${OUT}/https.body"
HTTPS_ERR="${OUT}/https.err"
: >"${HTTPS_HDR}"
: >"${HTTPS_BODY}"
set +e
curl -sS -D "${HTTPS_HDR}" -o "${HTTPS_BODY}" -w 'http_code=%{http_code}\n' \
  --connect-timeout 5 --max-time 20 \
  --proxy "${PROXY}" --proxytunnel -k \
  "https://${DOMAIN}/" >"${OUT}/https.meta" 2>"${HTTPS_ERR}"
HTTPS_RC=$?
set -e
echo "FACT https_curl_rc=${HTTPS_RC} https_meta=$(tr '\n' ' ' <"${OUT}/https.meta") https_err=$(head -c 240 "${HTTPS_ERR}" | tr '\n' ' ')"
echo "FACT https_body_bytes=$(wc -c <"${HTTPS_BODY}" | tr -d ' ')"

{
  echo "===== HTTP ${HTTP_CODE} headers ====="
  cat "${HTTP_HDR}"
  echo "===== HTTP body ====="
  cat "${HTTP_BODY}"
} >"${OUT}/http.dump"

echo "QA_BLOCK_DUMP_DONE out=${OUT}"

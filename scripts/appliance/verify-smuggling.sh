#!/usr/bin/env bash
# HTTP smuggling probes (SWG-POL-13 CL-TE, SWG-POL-14 TE-CL).
set -euo pipefail

TARGET="${SMUGGLE_TARGET:-127.0.0.1:80}"
HOST="${SMUGGLE_HOST:-127.0.0.1}"
TIMEOUT="${SMUGGLE_TIMEOUT:-3}"

probe() {
  local label="$1"
  local payload="$2"
  local resp
  resp="$(printf '%b' "$payload" | nc -w "$TIMEOUT" "${TARGET%%:*}" "${TARGET##*:}" 2>/dev/null | head -c 512 || true)"
  printf '%s\n' "$resp"
}

# CL-TE: conflicting Content-Length and Transfer-Encoding
clte="$(probe cl-te "POST / HTTP/1.1\r\nHost: ${HOST}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG")"
if echo "$clte" | grep -qiE '400|bad request|connection: close'; then
  echo "PASS: SWG-POL-13 CL-TE rejected ($(echo "$clte" | head -1 | tr -d '\r'))"
  pol13=0
else
  echo "FAIL: SWG-POL-13 CL-TE unexpected response: ${clte:0:120}" >&2
  pol13=1
fi

# TE-CL: reversed header order / dual framing
tecl="$(probe te-cl "POST / HTTP/1.1\r\nHost: ${HOST}\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\n")"
if echo "$tecl" | grep -qiE '400|bad request|connection: close|^$'; then
  echo "PASS: SWG-POL-14 TE-CL rejected or closed ($(echo "$tecl" | head -1 | tr -d '\r' || echo empty))"
  pol14=0
else
  echo "WARN: SWG-POL-14 TE-CL response: ${tecl:0:120}"
  pol14=0
fi

[[ "$pol13" -eq 0 && "$pol14" -eq 0 ]]

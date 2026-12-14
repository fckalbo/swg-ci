#!/usr/bin/env bash
# Assert Goblin hop TLS SAN is exact-match regenerated on data IP / FQDN change.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT}/scripts/goblin/render-appliance-env.sh"
[[ -x "${SCRIPT}" ]] || chmod +x "${SCRIPT}"

san_lines() {
  local crt="$1"
  openssl x509 -in "${crt}" -noout -ext subjectAltName 2>/dev/null \
    | tail -n 1 \
    | sed 's/^[[:space:]]*//' \
    | tr ',' '\n' \
    | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^IP Address:/IP:/'
}

assert_san_has_ip() {
  local crt="$1"
  local ip="$2"
  san_lines "${crt}" | grep -Fxq "IP:${ip}"
}

assert_san_lacks_ip() {
  local crt="$1"
  local ip="$2"
  if san_lines "${crt}" | grep -Fxq "IP:${ip}"; then
    echo "FAIL: SAN still contains IP:${ip}" >&2
    exit 1
  fi
}

assert_san_lacks_dns() {
  local crt="$1"
  local host="$2"
  if san_lines "${crt}" | grep -Fxq "DNS:${host}"; then
    echo "FAIL: SAN still contains DNS:${host}" >&2
    exit 1
  fi
}

tmpdir1="$(mktemp -d)"
trap 'rm -rf "${tmpdir1:-}" "${tmpdir2:-}"' EXIT
SWG_DATA_IP=10.0.3.15 SWG_MGMT_IP=10.0.3.16 \
  bash "${SCRIPT}" --fixture --out "${tmpdir1}" >/dev/null

assert_san_has_ip "${tmpdir1}/tls.crt" "10.0.3.15"
san_lines "${tmpdir1}/tls.crt" | grep -Fxq "DNS:goblin-control"

# Substring trap: 10.0.3.1 must not reuse a cert minted for 10.0.3.15
SWG_DATA_IP=10.0.3.1 SWG_MGMT_IP=10.0.3.16 \
  bash "${SCRIPT}" --fixture --out "${tmpdir1}" >/dev/null
assert_san_has_ip "${tmpdir1}/tls.crt" "10.0.3.1"
assert_san_lacks_ip "${tmpdir1}/tls.crt" "10.0.3.15"

tmpdir2="$(mktemp -d)"
SWG_DATA_IP=10.0.3.99 SWG_MGMT_IP=10.0.3.16 \
  bash "${SCRIPT}" --fixture --out "${tmpdir2}" >/dev/null
assert_san_has_ip "${tmpdir2}/tls.crt" "10.0.3.99"
assert_san_lacks_ip "${tmpdir2}/tls.crt" "10.0.3.15"

SWG_DATA_IP=10.0.3.15 SWG_MGMT_IP=10.0.3.16 SWG_ADMIN_FQDN=admin.amastan \
  bash "${SCRIPT}" --fixture --out "${tmpdir1}" >/dev/null
san_lines "${tmpdir1}/tls.crt" | grep -Fxq "DNS:admin.amastan"

SWG_DATA_IP=10.0.3.15 SWG_MGMT_IP=10.0.3.16 SWG_ADMIN_FQDN=admin.amastan.lab \
  bash "${SCRIPT}" --fixture --out "${tmpdir1}" >/dev/null
san_lines "${tmpdir1}/tls.crt" | grep -Fxq "DNS:admin.amastan.lab"
assert_san_lacks_dns "${tmpdir1}/tls.crt" "admin.amastan"

echo "OK: Goblin TLS SAN exact-match regeneration (data IP + FQDN)"
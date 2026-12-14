#!/usr/bin/env bash
# Fixture tests for scripts/ops/ensure-dlp-engine-token.sh (no secret values on stdout).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENSURE="${ROOT}/scripts/ops/ensure-dlp-engine-token.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

export SWG_ENV_FILE="${TMP}/.env"
chmod +x "${ENSURE}"

assert_mode_600() {
  local mode
  mode="$(stat -c '%a' "${SWG_ENV_FILE}")"
  [[ "${mode}" == "600" ]] || {
    echo "FAIL: expected .env mode 600, got ${mode}" >&2
    exit 1
  }
}

assert_no_secret_on_stdout() {
  local out="$1"
  if echo "${out}" | grep -qE '[0-9a-f]{64}'; then
    echo "FAIL: stdout looks like a hex token" >&2
    exit 1
  fi
  if echo "${out}" | grep -q 'DLP_ENGINE_INTERNAL_TOKEN='; then
    echo "FAIL: stdout contains token assignment" >&2
    exit 1
  fi
}

read_token() {
  sed -n 's/^DLP_ENGINE_INTERNAL_TOKEN=//p' "${SWG_ENV_FILE}" | tail -1
}

echo "==> missing .env → generated"
out="$("${ENSURE}" 2>&1)"
assert_no_secret_on_stdout "${out}"
assert_mode_600
token="$(read_token)"
[[ "${#token}" -ge 32 ]] || {
  echo "FAIL: token too short" >&2
  exit 1
}
echo "OK: generated (len=${#token})"

echo "==> strong token → kept"
strong="$(openssl rand -hex 32)"
printf 'DLP_ENGINE_INTERNAL_TOKEN=%s\n' "${strong}" >"${SWG_ENV_FILE}"
chmod 600 "${SWG_ENV_FILE}"
out="$("${ENSURE}" 2>&1)"
assert_no_secret_on_stdout "${out}"
[[ "$(read_token)" == "${strong}" ]] || {
  echo "FAIL: strong token was changed" >&2
  exit 1
}
echo "${out}" | grep -q 'kept existing' || {
  echo "FAIL: expected kept-existing message" >&2
  exit 1
}
echo "OK: kept"

echo "==> placeholder → replaced"
printf 'DLP_ENGINE_INTERNAL_TOKEN=lab-dlp-engine-token\n' >"${SWG_ENV_FILE}"
chmod 600 "${SWG_ENV_FILE}"
out="$("${ENSURE}" 2>&1)"
assert_no_secret_on_stdout "${out}"
new="$(read_token)"
[[ "${new}" != "lab-dlp-engine-token" ]] || {
  echo "FAIL: placeholder not replaced" >&2
  exit 1
}
echo "OK: replaced placeholder"

echo "ALL PASS: ensure-dlp-engine-token fixtures"

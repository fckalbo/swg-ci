#!/usr/bin/env bash
# Wait for sidecar health, then trigger one-shot Tranco whitelist + domain blocklist feed jobs.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"
WAIT_SECS="${WAIT_SECS:-180}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

section() { printf '\n==> %s\n' "$1"; }

wait_healthy() {
  local deadline=$((SECONDS + WAIT_SECS))
  section "Waiting for sidecar health (max ${WAIT_SECS}s)"
  while (( SECONDS < deadline )); do
    if curl -fsS "${SIDECAR_URL}/health" -o /dev/null 2>/dev/null; then
      echo "Sidecar healthy at ${SIDECAR_URL}"
      return 0
    fi
    sleep 5
  done
  echo "ERROR: sidecar not healthy at ${SIDECAR_URL}" >&2
  exit 1
}

mint_jwt() {
  python3 "$ROOT/scripts/identity/generate_jwt.py" \
    --sub bootstrap-policy-lists \
    --tenant_id global \
    --roles policy_editor,auditor \
    --exp_minutes 30 \
    --private_key_path "$JWT_KEY" 2>/dev/null | tail -n 1
}

poll_job() {
  local label="$1"
  local status_url="$2"
  local wait_secs="${3:-900}"
  local deadline=$((SECONDS + wait_secs))
  while (( SECONDS < deadline )); do
    local body
    body="$(curl -fsS "$status_url" -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
    local st
    st="$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))' <<<"$body")"
    if [[ "$st" == "done" ]]; then
      echo "OK: ${label} job done"
      echo "$body" | python3 -m json.tool
      return 0
    fi
    if [[ "$st" == "error" ]]; then
      echo "ERROR: ${label} job failed" >&2
      echo "$body" | python3 -m json.tool >&2
      return 1
    fi
    sleep 5
  done
  echo "ERROR: ${label} job timed out" >&2
  return 1
}

wait_healthy

if ! python3 -c "import jwt" 2>/dev/null; then
  echo "ERROR: PyJWT required (pip install PyJWT cryptography)" >&2
  exit 1
fi

ADMIN_JWT="$(mint_jwt)"
if [[ -z "$ADMIN_JWT" ]]; then
  echo "ERROR: could not mint admin JWT (check ${JWT_KEY})" >&2
  exit 1
fi

section "Queue Tranco whitelist refresh"
WL_RESP="$(curl -fsS -X POST "${SIDECAR_URL}/admin/whitelist/tranco/refresh" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
WL_JOB="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])' <<<"$WL_RESP")"
TRANCO_POLL_SECS="${TRANCO_POLL_SECS:-2400}"
poll_job "Tranco whitelist" "${SIDECAR_URL}/admin/whitelist/jobs/${WL_JOB}" "${TRANCO_POLL_SECS}"

section "Queue domain blocklist feed refresh"
BL_RESP="$(curl -fsS -X POST "${SIDECAR_URL}/admin/blocklist/feed/refresh" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
BL_JOB="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])' <<<"$BL_RESP")"
poll_job "Domain blocklist feed" "${SIDECAR_URL}/admin/blocklist/feed/jobs/${BL_JOB}"

section "Queue edge policy snapshot rebuild"
EDGE_RESP="$(curl -fsS -X POST "${SIDECAR_URL}/admin/edge-policy/rebuild?sync=true" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
echo "$EDGE_RESP" | python3 -m json.tool
if ! python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("version") else 1)' <<<"$EDGE_RESP"; then
  EDGE_POLL_SECS="${EDGE_POLICY_POLL_SECS:-600}"
  deadline=$((SECONDS + EDGE_POLL_SECS))
  while (( SECONDS < deadline )); do
    body="$(curl -fsS "${SIDECAR_URL}/admin/edge-policy/status" -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")")"
    if python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("ready") else 1)' <<<"$body"; then
      echo "OK: edge policy snapshot ready"
      echo "$body" | python3 -m json.tool
      break
    fi
    sleep 5
  done
fi

section "Policy list bootstrap complete"
echo "Leader workers will also refresh on WHITELIST_TRANCO_INTERVAL_SECONDS / DOMAIN_BLOCKLIST_FEED_INTERVAL_SECONDS."

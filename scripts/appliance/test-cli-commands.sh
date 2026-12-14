#!/usr/bin/env bash
# Smoke-test swg-admin.py commands against loopback sidecar (run on lab appliance).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CLI=(python3 scripts/ops/swg-admin.py)
FAIL=0

run() {
  local name="$1"
  shift
  echo "==> $name"
  if "$@"; then
    echo "OK: $name"
  else
    echo "FAIL: $name (exit $?)" >&2
    FAIL=$((FAIL + 1))
  fi
  echo
}

run "show health" "${CLI[@]}" show health
run "show ssh" "${CLI[@]}" show ssh
run "show endpoints" "${CLI[@]}" show endpoints --limit 20
run "show dlp policy" "${CLI[@]}" show dlp policy
run "show dlp fingerprints" "${CLI[@]}" show dlp fingerprints
# GET /api/v1/admin/dlp/exceptions is in workspace sidecar; live image OpenAPI omits it.
echo "==> show dlp exceptions"
if "${CLI[@]}" show dlp exceptions; then
  echo "OK: show dlp exceptions"
else
  if "${CLI[@]}" show dlp exceptions 2>&1 | grep -q 'Not Found'; then
    echo "SKIP: show dlp exceptions (live sidecar image has no GET /exceptions)"
  else
    echo "FAIL: show dlp exceptions" >&2
    FAIL=$((FAIL + 1))
  fi
fi
echo
# LDAP computers 404 when Keycloak has no user-storage provider.
echo "==> show identity computers"
if "${CLI[@]}" show identity computers; then
  echo "OK: show identity computers"
else
  if "${CLI[@]}" show identity computers 2>&1 | grep -q 'No LDAP user storage provider'; then
    echo "SKIP: show identity computers (LDAP federation not configured)"
  else
    echo "FAIL: show identity computers" >&2
    FAIL=$((FAIL + 1))
  fi
fi
echo
run "show certs" "${CLI[@]}" show certs
run "show health-details" "${CLI[@]}" show health-details
run "show system-health" "${CLI[@]}" show system-health
run "show sessions" "${CLI[@]}" show sessions
run "show running-config" "${CLI[@]}" --roles superadmin show running-config
run "show resources logs" "${CLI[@]}" show resources logs
run "show network status" "${CLI[@]}" --roles superadmin show network status || {
  if "${CLI[@]}" --roles superadmin show network status 2>&1 | grep -q 'SWG_APPLIANCE_MODE'; then
    echo "SKIP: show network status (SWG_APPLIANCE_MODE not enabled on sidecar)"
    echo
  else
    FAIL=$((FAIL + 1))
  fi
}
run "show network dns" "${CLI[@]}" --roles admin show network dns
run "show network client-gateway" "${CLI[@]}" --roles superadmin show network client-gateway
run "show leader" "${CLI[@]}" show leader
run "show blocklist page 1" "${CLI[@]}" show blocklist --page 1 --page-size 50
run "show whitelist page 1" "${CLI[@]}" show whitelist --page 1 --page-size 50
run "show appeals" "${CLI[@]}" show appeals --limit 5
APPEAL_ID="$("${CLI[@]}" show appeals --status pending --limit 1 2>/dev/null   | python3 -c "import sys,json; d=json.load(sys.stdin); print((d.get('appeals') or [{}])[0].get('appeal_id',''))" 2>/dev/null || true)"
run "logs services" "${CLI[@]}" logs services
run "backup list" "${CLI[@]}" --roles superadmin backup list
run "models show-status" "${CLI[@]}" --roles superadmin models show-status

GATEWAY_IP="${SWG_DATA_IP:-192.168.122.79}"
run "configure client-gateway" "${CLI[@]}" --roles superadmin configure client-gateway "${GATEWAY_IP}" --http-port 80 --https-port 443

run "retrain edge-ai (queue)" "${CLI[@]}" --roles superadmin retrain edge-ai

# Non-destructive policy job queue (do not --wait long jobs)
run "policy blocklist-feed-refresh queue" "${CLI[@]}" policy blocklist-feed-refresh

# Model export (requires models volume mounted in sidecar)
TMP="$(mktemp -d)"
if [[ -d models/edge_ai/1/model_files ]] && [[ -n "$(ls -A models/edge_ai/1/model_files 2>/dev/null)" ]] && [[ "${SKIP_MODEL_DOWNLOAD:-0}" != "1" ]]; then
  run "models download edge_ai" "${CLI[@]}" --roles admin models download edge_ai --output "$TMP/edge.tar.gz"
else
  echo "SKIP: models download edge_ai (host models/edge_ai empty or missing)"
  echo
fi
rm -rf "$TMP"

# Appeal workflow (approve then deny would need two ids; smoke-test approve only)
if [[ -n "${APPEAL_ID:-}" ]]; then
  run "configure appeal approve" "${CLI[@]}" configure appeal approve "$APPEAL_ID"
else
  echo "SKIP: configure appeal approve (no pending appeals)"
  echo
fi

if [[ "$FAIL" -gt 0 ]]; then
  echo "CLI smoke test: $FAIL failure(s)" >&2
  exit 1
fi
echo "CLI smoke test: all checks passed"

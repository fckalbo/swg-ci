#!/usr/bin/env bash
# API smoke for first-run onboarding chain (no browser).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"

section() { printf '\n==> %s\n' "$1"; }

section "Mint superadmin JWT"
TOKEN="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub onboarding-smoke --tenant_id global --roles superadmin 2>/dev/null | tail -n1)"
AUTH=(-H @"$(amastan_bearer_hdr "${TOKEN}")")

section "License status"
curl -sf "${SIDECAR_URL}/admin/license/status" "${AUTH[@]}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("license:", d.get("status", d))'

section "Network status"
curl -sf "${SIDECAR_URL}/admin/network/status" "${AUTH[@]}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("network:", d.get("state"), "setup_required=", d.get("setup_required"), "agent=", d.get("agent_reachable"))'

section "Client gateway + PAC suggestion"
curl -sf "${SIDECAR_URL}/admin/network/client-gateway" "${AUTH[@]}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("gateway:", d.get("gateway_host"), "suggested:", d.get("suggested_gateway_host"))'

section "Email config"
curl -sf "${SIDECAR_URL}/admin/email/config" "${AUTH[@]}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("quarantine:", d.get("quarantine_dir"))'

section "Classify canary"
CLASSIFY_TOKEN="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub onboarding-smoke --tenant_id global --roles superadmin --audience swg-classify 2>/dev/null | tail -n1)"
curl -sf "${SIDECAR_URL}/classify/test-canary" -H @"$(amastan_bearer_hdr "${CLASSIFY_TOKEN}")" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("canary:", d.get("verdict"))'

section "Enrollment code"
curl -sf -X POST "${SIDECAR_URL}/admin/endpoints/enrollment-codes" \
  -H @"$(amastan_bearer_hdr "${TOKEN}")" -H "Content-Type: application/json" \
  -d '{"ttl_minutes":30,"max_uses":1}' | python3 -c 'import sys,json; d=json.load(sys.stdin); print("code:", d.get("code","?")[:8]+"…")'

section "Traffic summary"
curl -sf "${SIDECAR_URL}/api/dashboard/traffic-summary?hours=24" "${AUTH[@]}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("traffic:", d.get("total_requests"), "users:", d.get("unique_users"), "hours:", len(d.get("requests_per_hour") or []))'

section "Email summary"
curl -sf "${SIDECAR_URL}/api/dashboard/email-summary?hours=24" "${AUTH[@]}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("email:", d.get("total_url_checks"), "block:", d.get("block"), "rate:", d.get("block_rate_percent"))'

echo "onboarding-api-smoke.sh: PASSED"

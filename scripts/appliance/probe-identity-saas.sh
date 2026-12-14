#!/usr/bin/env bash
# Classify the ~20 identity/SaaS hosts that timed out at Triton (fail-closed).
# ForceCommand-safe. Expects sidecar on 127.0.0.1:8010. Does not set FAIL_OPEN.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
TOKEN="$(python3 scripts/identity/generate_jwt.py --sub leftover-saas --tenant_id global --audience swg-classify --roles classify --private_key_path config/jwt/private.pem 2>/dev/null | tail -n1 || true)"
fail=0
while read -r host; do
  [[ -z "${host}" || "${host}" == \#* ]] && continue
  url="https://${host}/"
  if [[ -n "${TOKEN}" ]]; then
    body="$(curl -sf --max-time 8 -H @"$(amastan_bearer_hdr "${TOKEN}")" -H 'Content-Type: application/json' \
      -d "{\"url\":\"${url}\"}" "${SIDECAR}/classify" || echo '{}')"
  else
    body="$(curl -sf --max-time 8 -H 'Content-Type: application/json' \
      -d "{\"url\":\"${url}\"}" "${SIDECAR}/classify" || echo '{}')"
  fi
  verdict="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read() or "{}").get("verdict",""))' <<<"${body}")"
  reason="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read() or "{}").get("reason",""))' <<<"${body}")"
  echo "FACT ${host} verdict=${verdict} reason=${reason}"
  if [[ "${verdict}" != "allow" ]]; then
    fail=1
  fi
done <<'HOSTS'
login.microsoft.com
login.microsoftonline.com
login.live.com
accounts.google.com
outlook.office.com
outlook.office365.com
onedrive.live.com
teams.microsoft.com
officeapps.live.com
graph.microsoft.com
docs.google.com
drive.google.com
calendar.google.com
meet.google.com
hangouts.google.com
workspace.google.com
aws.amazon.com
s3.amazonaws.com
lightning.force.com
hana.ondemand.com
HOSTS
if [[ "${fail}" -ne 0 ]]; then
  echo "FAIL: some identity SaaS hosts were not allow" >&2
  exit 1
fi
echo "PASS: identity SaaS classify allow"

#!/usr/bin/env bash
# Automate server-side portions of docs/ops/endpoint-dlp-acceptance.md against live :8010.
# Does NOT tear down HA. Cross-OS USB/native enforce remains agent-side (manual/SystemsAgent).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
SIDECAR="${SIDECAR%/}"
RESULTS_DIR="${ENDPOINT_DLP_ACCEPTANCE_OUT:-${ROOT}/docs/ops}"
RESULTS_FILE="${RESULTS_DIR}/endpoint-dlp-acceptance-results.md"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"' EXIT
PASS=0
FAIL=0
SKIP=0
LINES=()

log() { echo "$*"; LINES+=("$*"); }
pass() { PASS=$((PASS + 1)); log "PASS: $*"; }
fail() { FAIL=$((FAIL + 1)); log "FAIL: $*"; }
skip() { SKIP=$((SKIP + 1)); log "SKIP: $*"; }

write_results() {
  mkdir -p "${RESULTS_DIR}"
  {
    echo "# Endpoint DLP acceptance results"
    echo
    echo "Automated server-side smoke for \`docs/ops/endpoint-dlp-acceptance.md\`."
    echo
    printf '%s\n' "${LINES[@]}"
  } >"${RESULTS_FILE}"
  echo "Wrote ${RESULTS_FILE}"
}

mint_admin() {
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub endpoint-dlp-acceptance --tenant_id global --roles superadmin \
    --private_key_path "${ROOT}/config/jwt/private.pem" 2>/dev/null | tail -n1
}

# Writes HTTP code to $1, body to $2
http_json_files() {
  local out_code="$1" out_body="$2" method="$3" path="$4" token="${5:-}" body="${6:-}"
  local args=(-sS -o "${out_body}" -w '%{http_code}' -X "${method}" -H "Content-Type: application/json")
  if [[ -n "${token}" ]]; then
    args+=(-H @"$(amastan_bearer_hdr "${token}")")
  fi
  if [[ -n "${body}" ]]; then
    args+=(-d "${body}")
  fi
  local code
  code="$(curl "${args[@]}" "${SIDECAR}${path}" || echo 000)"
  printf '%s' "${code}" >"${out_code}"
}

json_field_file() {
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(d.get(sys.argv[2],'') if isinstance(d, dict) else '')" "$1" "$2"
}

protection_for_file() {
  local body_file="$1" did="$2"
  DEVICE_ID="${did}" python3 -c '
import json, os, sys
d = json.load(open(sys.argv[1]))
items = d.get("items") or d.get("devices") or d.get("endpoints") or []
did = os.environ["DEVICE_ID"]
row = next((x for x in items if str(x.get("device_id") or x.get("id") or "") == did), None)
print((row or {}).get("protection_state") or "")
' "${body_file}"
}

log "# Endpoint DLP acceptance smoke"
log ""
log "- Started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "- Sidecar: ${SIDECAR}"
log ""

if curl -sf --max-time 5 "${SIDECAR}/health" >/dev/null; then
  pass "sidecar health ${SIDECAR}/health"
else
  fail "sidecar health unreachable at ${SIDECAR}/health"
  write_results
  exit 1
fi

ADMIN_JWT="$(mint_admin || true)"
if [[ -z "${ADMIN_JWT}" || "${ADMIN_JWT}" != eyJ* ]]; then
  fail "mint admin JWT"
  write_results
  exit 1
fi
pass "mint admin JWT"

http_json_files "${WORKDIR}/pkg.code" "${WORKDIR}/pkg.body" GET /admin/endpoints/agent-packages "${ADMIN_JWT}"
if [[ "$(cat "${WORKDIR}/pkg.code")" == "200" ]] \
  && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if (d.get("windows") or {}).get("available") else 1)' "${WORKDIR}/pkg.body"; then
  pass "GET /admin/endpoints/agent-packages windows available=true"
else
  fail "GET /admin/endpoints/agent-packages http=$(cat "${WORKDIR}/pkg.code")"
fi

http_json_files "${WORKDIR}/code.code" "${WORKDIR}/code.body" POST /admin/endpoints/enrollment-codes "${ADMIN_JWT}" \
  '{"ttl_minutes":30,"max_uses":1,"label":"endpoint-dlp-acceptance"}'
if [[ "$(cat "${WORKDIR}/code.code")" != "200" ]]; then
  fail "enrollment-codes http=$(cat "${WORKDIR}/code.code") $(head -c 200 "${WORKDIR}/code.body")"
  write_results
  exit 1
fi
ENROLL_CODE="$(json_field_file "${WORKDIR}/code.body" code)"
pass "mint enrollment code"

http_json_files "${WORKDIR}/enroll.code" "${WORKDIR}/enroll.body" POST /pilot/enroll "" \
  "{\"code\":\"${ENROLL_CODE}\",\"hostname\":\"dlp-accept-smoke\",\"os\":\"linux\"}"
if [[ "$(cat "${WORKDIR}/enroll.code")" != "200" ]]; then
  fail "POST /pilot/enroll http=$(cat "${WORKDIR}/enroll.code") $(head -c 300 "${WORKDIR}/enroll.body")"
  write_results
  exit 1
fi
DEVICE_TOKEN="$(json_field_file "${WORKDIR}/enroll.body" device_token)"
DEVICE_ID="$(json_field_file "${WORKDIR}/enroll.body" device_id)"
if [[ -z "${DEVICE_TOKEN}" || -z "${DEVICE_ID}" ]]; then
  fail "enroll missing device_token/device_id"
  write_results
  exit 1
fi
pass "POST /pilot/enroll device_id=${DEVICE_ID}"

http_json_files "${WORKDIR}/hb.code" "${WORKDIR}/hb.body" POST /pilot/heartbeat "${DEVICE_TOKEN}" \
  '{"os":"linux","proxy_ok":true,"offline_spool_depth":0,"protection_hint":"protected"}'
[[ "$(cat "${WORKDIR}/hb.code")" == "200" ]] && pass "POST /pilot/heartbeat (proxy_ok=true)" \
  || fail "POST /pilot/heartbeat http=$(cat "${WORKDIR}/hb.code")"

http_json_files "${WORKDIR}/ds.code" "${WORKDIR}/ds.body" GET /pilot/desired-state "${DEVICE_TOKEN}"
VER=1
if [[ "$(cat "${WORKDIR}/ds.code")" == "200" ]]; then
  pass "GET /pilot/desired-state"
  VER="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("version") or d.get("applied_version") or 1)' "${WORKDIR}/ds.body")"
else
  fail "GET /pilot/desired-state http=$(cat "${WORKDIR}/ds.code")"
fi

ACK_BODY="$(VER="${VER}" python3 -c 'import json,os; print(json.dumps({
  "applied_version": int(os.environ.get("VER") or 1),
  "proxy_ok": True, "ca_ok": True, "dns_ok": True, "browser_ok": True,
  "dlp_spool_depth": 0, "offline_spool_depth": 0, "os": "linux",
  "last_drift": "", "drift_count": 0,
}))')"
http_json_files "${WORKDIR}/ack.code" "${WORKDIR}/ack.body" POST /pilot/desired-state/ack "${DEVICE_TOKEN}" "${ACK_BODY}"
[[ "$(cat "${WORKDIR}/ack.code")" == "200" ]] && pass "POST /pilot/desired-state/ack (proxy_ok=true)" \
  || fail "POST /pilot/desired-state/ack http=$(cat "${WORKDIR}/ack.code")"

http_json_files "${WORKDIR}/ep.code" "${WORKDIR}/ep.body" GET "/admin/endpoints?limit=100" "${ADMIN_JWT}"
if [[ "$(cat "${WORKDIR}/ep.code")" == "200" ]]; then
  STATE="$(protection_for_file "${WORKDIR}/ep.body" "${DEVICE_ID}")"
  if [[ "${STATE}" == "protected" ]]; then
    pass "admin protection_state=protected (online in-path fixture)"
  else
    fail "admin protection_state expected protected got '${STATE}'"
  fi
else
  fail "GET /admin/endpoints http=$(cat "${WORKDIR}/ep.code")"
fi

ACK2="$(VER="${VER}" python3 -c 'import json,os; print(json.dumps({
  "applied_version": int(os.environ.get("VER") or 1),
  "proxy_ok": False, "ca_ok": True, "dns_ok": True, "browser_ok": True,
  "dlp_spool_depth": 0, "offline_spool_depth": 2, "os": "linux",
  "last_drift": "pac_cleared", "drift_count": 1,
}))')"
http_json_files "${WORKDIR}/ack2.code" "${WORKDIR}/ack2.body" POST /pilot/desired-state/ack "${DEVICE_TOKEN}" "${ACK2}"
http_json_files "${WORKDIR}/hb2.code" "${WORKDIR}/hb2.body" POST /pilot/heartbeat "${DEVICE_TOKEN}" \
  '{"os":"linux","proxy_ok":false,"offline_spool_depth":2,"protection_hint":"endpoint_only"}'
http_json_files "${WORKDIR}/ep2.code" "${WORKDIR}/ep2.body" GET "/admin/endpoints?limit=100" "${ADMIN_JWT}"
STATE2="$(protection_for_file "${WORKDIR}/ep2.body" "${DEVICE_ID}")"
if [[ "$(cat "${WORKDIR}/ack2.code")" == "200" && "$(cat "${WORKDIR}/hb2.code")" == "200" && "${STATE2}" == "endpoint_only" ]]; then
  pass "bypass fixture protection_state=endpoint_only (PAC cleared)"
else
  fail "bypass fixture expected endpoint_only got state='${STATE2}' ack=$(cat "${WORKDIR}/ack2.code") hb=$(cat "${WORKDIR}/hb2.code")"
fi

CORR="$(python3 -c 'import uuid; print(uuid.uuid4())')"
EV_BODY="$(CORR="${CORR}" python3 -c 'import json,os; print(json.dumps({
  "events": [{
    "correlation_id": os.environ["CORR"],
    "path": r"C:\Users\lab\Restricted\secret.docx",
    "file_name": "secret.docx",
    "file_hash": "sha256:acceptance-fixture",
    "file_size": 4096,
    "mime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "dest_class": "usb",
    "offline_buffered": True,
    "os": "windows",
    "content_hit": "pci_pan",
    "action": "copy",
    "label": "Restricted",
  }]
}))')"
http_json_files "${WORKDIR}/ev.code" "${WORKDIR}/ev.body" POST /pilot/dlp/events "${DEVICE_TOKEN}" "${EV_BODY}"
EV_HTTP="$(cat "${WORKDIR}/ev.code")"
if [[ "${EV_HTTP}" == "200" ]]; then
  if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if isinstance(d.get("decisions"), list) else 1)' "${WORKDIR}/ev.body"; then
    pass "POST /pilot/dlp/events offline_buffered=true returns decisions[]"
  else
    fail "POST /pilot/dlp/events missing decisions[]"
  fi
elif [[ "${EV_HTTP}" == "403" ]]; then
  skip "POST /pilot/dlp/events FEATURE_REQUIRED (license)"
else
  fail "POST /pilot/dlp/events http=${EV_HTTP} $(head -c 200 "${WORKDIR}/ev.body")"
fi

OUT_BODY="$(CORR="${CORR}" python3 -c 'import json,os; print(json.dumps({
  "outcomes": [{"correlation_id": os.environ["CORR"], "local_action": "blocked", "inline": True}]
}))')"
http_json_files "${WORKDIR}/out.code" "${WORKDIR}/out.body" POST /pilot/dlp/decision-outcomes "${DEVICE_TOKEN}" "${OUT_BODY}"
if [[ "$(cat "${WORKDIR}/out.code")" == "200" ]]; then
  ACCEPTED="$(json_field_file "${WORKDIR}/out.body" accepted)"
  if [[ "${ACCEPTED}" == "1" ]]; then
    pass "POST /pilot/dlp/decision-outcomes accepted=${ACCEPTED}"
  else
    fail "decision-outcomes accepted=${ACCEPTED}"
  fi
else
  fail "POST /pilot/dlp/decision-outcomes http=$(cat "${WORKDIR}/out.code")"
fi

http_json_files "${WORKDIR}/pol.code" "${WORKDIR}/pol.body" GET /pilot/dlp/policy "${DEVICE_TOKEN}"
POL_HTTP="$(cat "${WORKDIR}/pol.code")"
if [[ "${POL_HTTP}" == "200" ]]; then
  pass "GET /pilot/dlp/policy"
elif [[ "${POL_HTTP}" == "403" ]]; then
  skip "GET /pilot/dlp/policy FEATURE_REQUIRED"
else
  fail "GET /pilot/dlp/policy http=${POL_HTTP}"
fi

skip "Online USB Restricted blocked (requires enrolled OS agent + USB hardware)"
skip "Offline Restricted USB spool v2 encrypt (agent-local)"
skip "Appliance unreachable mid-session (agent-local; not tearing down HA)"
skip "Reconnect flush ≤100 batch at scale (partially covered by events API ≤100)"

# SystemsAgent gate when tree + Go toolchain are present (laptop/builder).
# Appliance ForceCommand runners often lack Go — skip rather than fail HA smoke.
SA_ROOT="${SWG_SYSTEMSAGENT:-}"
if [[ -z "${SA_ROOT}" ]]; then
  for cand in "${HOME}/SystemsAgent" "${ROOT}/../SystemsAgent" /home/odinzero/Documents/SystemsAgent; do
    if [[ -x "${cand}/scripts/smoke/gate-cross-os.sh" ]]; then
      SA_ROOT="${cand}"
      break
    fi
  done
fi
export PATH="${PATH:-}:/home/odinzero/sdk/go/bin:/usr/local/go/bin"
if [[ -n "${SA_ROOT}" && -x "${SA_ROOT}/scripts/smoke/gate-cross-os.sh" ]] && command -v go >/dev/null 2>&1; then
  if (cd "${SA_ROOT}" && bash scripts/smoke/gate-cross-os.sh) >/tmp/sa-gate.out 2>&1; then
    pass "SystemsAgent gate-cross-os.sh"
  else
    fail "SystemsAgent gate-cross-os.sh (see /tmp/sa-gate.out)"
  fi
elif [[ -n "${SA_ROOT}" && -x "${SA_ROOT}/scripts/smoke/gate-cross-os.sh" ]]; then
  skip "SystemsAgent gate present but go toolchain missing on runner (ran on builder/CI)"
else
  skip "Cross-OS go test / native stubs (SystemsAgent tree not on runner; CI covers)"
fi

# WinVM live enroll — probe only; never tear down HA when offline.
WINVM_IP="${WINVM01_IP:-192.168.122.11}"
if ping -c 1 -W 2 "${WINVM_IP}" >/dev/null 2>&1; then
  skip "WinVM01 ${WINVM_IP} reachable — run Install-SWG-Agent.ps1 + smoke-dlp-day1.ps1 manually"
else
  skip "WinVM01 ${WINVM_IP} offline (ping fail) — USB/live agent cases deferred"
fi

log ""
log "## Summary"
log "- pass=${PASS} fail=${FAIL} skip=${SKIP}"
log "- Finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "- Results file: ${RESULTS_FILE}"

write_results
[[ "${FAIL}" -eq 0 ]]

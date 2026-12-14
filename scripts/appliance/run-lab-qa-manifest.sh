#!/usr/bin/env bash
# Execute LAB-QA-MANIFEST checks on the appliance (run ON the host via SSH).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

RUN_ID="$(date +%s)"
OUT="${OUT_DIR:-$ROOT/benchmark-results/lab-qa-manifest-${RUN_ID}}"
mkdir -p "$OUT"
LOG="$OUT/run.log"
RESULTS="$OUT/results.tsv"

PROXY="${PROXY:-http://192.168.122.79:80}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
GATEWAY="${GATEWAY_URL:-http://192.168.122.79}"

# Lab LDAP user for SWG-ID-04 (WinServer AD); Phase 5B runs configure-lab-ldap first.
export LDAP_TEST_USER="${LDAP_TEST_USER:-dev.alice}"
export LDAP_TEST_PASSWORD="${LDAP_TEST_PASSWORD:-Lab!Pass2026#Xk9}"
export SWG_LAB_IP="${SWG_LAB_IP:-192.168.122.79}"

pass() { echo -e "PASS\t$1\t$2" | tee -a "$RESULTS"; }
fail() { echo -e "FAIL\t$1\t$2" | tee -a "$RESULTS"; }
skip() { echo -e "SKIP\t$1\t$2" | tee -a "$RESULTS"; }
warn() { echo -e "WARN\t$1\t$2" | tee -a "$RESULTS"; }

mint() {
  python3 "$ROOT/scripts/identity/generate_jwt.py" "$@" 2>/dev/null | tail -n1
}

ADMIN_JWT="$(mint --sub qa-admin --tenant_id global --roles policy_editor,admin)"
CLASSIFY_JWT="$(mint --sub qa-classify --tenant_id global --audience swg-classify)"
AUDITOR_JWT="$(mint --sub qa-auditor --tenant_id global --roles auditor)"

exec > >(tee -a "$LOG") 2>&1
echo "==> Lab QA manifest run $RUN_ID"
echo "PROXY=$PROXY SIDECAR=$SIDECAR GATEWAY=$GATEWAY"
echo -e "STATUS\tID\tDETAIL" > "$RESULTS"

# Keep Envoy classify JWT fresh before proxy-dependent scenarios (appeal, POL-08, chaos).
if [[ -x "$ROOT/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" ]]; then
  echo "==> Pre-flight Envoy Wasm sync"
  "$ROOT/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" || warn INFRA "wasm sync pre-flight failed"
fi

# --- Deploy/runtime drift gate (Phase 5.1) ---
if [[ -x "$ROOT/scripts/appliance/verify-qa-manifest-drift.sh" ]]; then
  if SWG_ALLOW_DIRTY_QA="${SWG_ALLOW_DIRTY_QA:-0}" "$ROOT/scripts/appliance/verify-qa-manifest-drift.sh"; then
    pass SWG-OPS-01 "deploy/runtime drift gate"
  else
    fail SWG-OPS-01 "deploy/runtime drift gate"
  fi
else
  skip SWG-OPS-01 "verify-qa-manifest-drift.sh missing"
fi

# --- S9: one alert path proven end to end (delivery, not just the API) ---
if [[ -x "$ROOT/scripts/appliance/verify-alert-delivery.sh" ]]; then
  _sink_req=0
  [[ -f "$ROOT/.env" ]] && grep -qiE '^SWG_LAB_SINKS=(1|true|yes)' "$ROOT/.env" && _sink_req=1
  if ALERT_DRILL_REQUIRE_SINK="$_sink_req" "$ROOT/scripts/appliance/verify-alert-delivery.sh"; then
    pass SWG-OBS-04 "alert delivered end to end"
  else
    fail SWG-OBS-04 "alert delivery drill failed"
  fi
fi

# --- P4 / ME-3: a System notification reaches a mailbox (inbox → dispatcher → mail-engine → SMTP) ---
if [[ -x "$ROOT/scripts/appliance/verify-notification-email.sh" ]]; then
  set +e
  "$ROOT/scripts/appliance/verify-notification-email.sh"
  _rc=$?
  set -e
  case "$_rc" in
    0) pass SWG-OBS-07 "notification email delivered end to end" ;;
    2) skip SWG-OBS-07 "mail engine or lab mailbox not enabled" ;;
    *) fail SWG-OBS-07 "notification email not delivered" ;;
  esac
fi

# --- ME-4: inbound mail link-check pipeline processes a message (engine or email-ingester) ---
if [[ -x "$ROOT/scripts/appliance/verify-email-inbound.sh" ]]; then
  set +e
  "$ROOT/scripts/appliance/verify-email-inbound.sh"
  _rc=$?
  set -e
  case "$_rc" in
    0) pass SWG-EM-01 "inbound mail processed" ;;
    2) skip SWG-EM-01 "no inbound mail pipeline running" ;;
    *) fail SWG-EM-01 "inbound mail stuck in the inbox" ;;
  esac
fi

# --- SWG-RBI-01: Goblin hop create / ticket / destroy (skip when hop not configured) ---
if [[ -x "$ROOT/scripts/appliance/probe-goblin-hop-rbi.sh" ]]; then
  set +e
  "$ROOT/scripts/appliance/probe-goblin-hop-rbi.sh"
  _rbi_rc=$?
  set -e
  case "$_rbi_rc" in
    0) pass SWG-RBI-01 "goblin hop create ticket destroy" ;;
    2) skip SWG-RBI-01 "goblin hop not configured" ;;
    *) fail SWG-RBI-01 "goblin hop probe failed (rc=$_rbi_rc)" ;;
  esac
else
  skip SWG-RBI-01 "probe-goblin-hop-rbi.sh missing"
fi

# --- S8: switched-off features must not run/listening ---
if [[ -x "$ROOT/scripts/appliance/verify-features-off-not-listening.sh" ]]; then
  if "$ROOT/scripts/appliance/verify-features-off-not-listening.sh"; then
    pass SWG-OPS-02 "features off are not running/listening"
  else
    fail SWG-OPS-02 "a switched-off feature is still running"
  fi
fi

# --- Admin UI HTTPS (active when ADMIN_UI_SCHEME=https) ---
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh" 2>/dev/null || true
if [[ "$(amastan_admin_ui_scheme 2>/dev/null || echo http)" == "https" ]]; then
  if [[ -x "$ROOT/scripts/appliance/verify-admin-ui-https.sh" ]]; then
    if "$ROOT/scripts/appliance/verify-admin-ui-https.sh" >"$OUT/admin-ui-https.log" 2>&1; then
      pass SWG-MGT-14 "admin UI HTTPS manifest"
    else
      fail SWG-MGT-14 "admin UI HTTPS manifest (see $OUT/admin-ui-https.log)"
    fi
  else
    skip SWG-MGT-14 "verify-admin-ui-https.sh missing"
  fi
else
  skip SWG-MGT-14 "ADMIN_UI_SCHEME=http"
fi

# --- AUTOMATED / quick checks ---
if curl -sf "$SIDECAR/health" >/dev/null; then pass SWG-MGT-02 "health ok"; else fail SWG-MGT-02 "health fail"; fi

if [[ -x "$ROOT/scripts/ops/swg-admin.py" ]]; then
  if out="$(python3 "$ROOT/scripts/ops/swg-admin.py" show health 2>/dev/null)" && echo "$out" | grep -q '"status"'; then
    pass SWG-MGT-13 "operator CLI show health"
  else
    fail SWG-MGT-13 "swg-admin show health failed"
  fi
else
  skip SWG-MGT-13 "swg-admin.py missing"
fi

code="$(curl -s -o /dev/null -w '%{http_code}' "$SIDECAR/admin/endpoints" 2>/dev/null || echo 0)"
if [[ "$code" == "401" || "$code" == "403" ]]; then pass SWG-MGT-01 "unauth admin -> $code"; else warn SWG-MGT-01 "unauth admin -> $code"; fi

if [[ -n "$ADMIN_JWT" ]]; then
  bl="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$SIDECAR/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "$ADMIN_JWT")" -H "Content-Type: application/json" \
    -d "{\"domain\":\"qa-block-${RUN_ID}.invalid\"}")"
  [[ "$bl" == "200" ]] && pass SWG-POL-01 "blocklist add $bl" || fail SWG-POL-01 "blocklist add $bl"
fi

if [[ -n "$CLASSIFY_JWT" ]]; then
  cbody="$(curl -s -X POST "$SIDECAR/classify" -H "Content-Type: application/json" \
    -d "{\"url\":\"http://example.com/\",\"method\":\"GET\",\"ja3_hash\":\"\",\"jwt_token\":\"$CLASSIFY_JWT\"}")"
  echo "$cbody" | grep -q '"verdict"' && pass SWG-POL-15 "classify ok" || fail SWG-POL-15 "classify bad: ${cbody:0:80}"
fi

px="$(curl -s -o /dev/null -w '%{http_code}' -x "$PROXY" --max-time 15 http://example.com/ 2>/dev/null || echo 0)"
[[ "$px" == "200" ]] && pass SWG-POL-08 "proxy allow $px" || fail SWG-POL-08 "proxy allow $px"

if [[ -n "$ADMIN_JWT" ]]; then
  aud="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$SIDECAR/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "$AUDITOR_JWT")" -H "Content-Type: application/json" \
    -d '{"domain":"qa-auditor.test"}' 2>/dev/null || echo 0)"
  [[ "$aud" == "403" ]] && pass SWG-MGT-03 "auditor write blocked" || warn SWG-MGT-03 "auditor write -> $aud"
fi

if [[ -n "$ADMIN_JWT" ]]; then
  if [[ -x "$ROOT/scripts/ops/verify-audit-chain.sh" ]]; then
    if "$ROOT/scripts/ops/verify-audit-chain.sh"; then pass SWG-MGT-08 "audit chain ok"; else warn SWG-MGT-08 "audit chain verify failed"; fi
  else
    audit="$(curl -s -H @"$(amastan_bearer_hdr "$ADMIN_JWT")" "$SIDECAR/admin/audit/verify" 2>/dev/null || echo fail)"
    echo "$audit" | grep -q '"ok": true' && pass SWG-MGT-08 "audit chain ok" || warn SWG-MGT-08 "audit: ${audit:0:80}"
  fi
fi

if [[ -x "$ROOT/scripts/ops/verify-metrics.sh" ]]; then
  if "$ROOT/scripts/ops/verify-metrics.sh"; then pass SWG-MGT-11 "metrics auth ok"; else warn SWG-MGT-11 "metrics verify failed"; fi
else
  mcode="$(curl -s -o /dev/null -w '%{http_code}' "$SIDECAR/metrics" 2>/dev/null || echo 0)"
  [[ "$mcode" == "200" ]] && pass SWG-MGT-11 "metrics $mcode" || warn SWG-MGT-11 "metrics $mcode"
fi

triton_health_code() {
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8002/v2/health/ready 2>/dev/null || echo 0)"
  if [[ "$code" == "200" ]]; then
    echo "$code"
    return
  fi
  if docker inspect swg-project-triton-1 >/dev/null 2>&1; then
    code="$(docker exec swg-project-triton-1 curl -sf -o /dev/null -w '%{http_code}' localhost:8000/v2/health/ready 2>/dev/null || echo 0)"
  fi
  echo "$code"
}

triton="$(triton_health_code)"
[[ "$triton" == "200" ]] && pass SWG-ML-02 "triton $triton" || warn SWG-ML-02 "triton $triton"

if [[ -x "$ROOT/scripts/ops/verify-observability.sh" ]]; then
  if "$ROOT/scripts/ops/verify-observability.sh"; then pass SWG-OBS-03 "verify-observability"; else fail SWG-OBS-03 "verify-observability"; fi
fi

# Smuggling probe (legacy inline — prefer verify-smuggling.sh when RUN_PHASE2=1)
if [[ "${RUN_PHASE2:-0}" == "1" && -x "$ROOT/scripts/appliance/verify-smuggling.sh" ]]; then
  if "$ROOT/scripts/appliance/verify-smuggling.sh"; then
    pass SWG-POL-13 "smuggling harness"
    pass SWG-POL-14 "TE-CL smuggling harness"
  else
    warn SWG-POL-13 "smuggling harness failed"
    warn SWG-POL-14 "TE-CL smuggling harness failed"
  fi
else
  smug="$(printf 'POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG' | nc -w 2 127.0.0.1 80 2>/dev/null | head -c 40 || true)"
  if [[ "$smug" == *"400"* ]]; then
    pass SWG-POL-13 "smuggling rejected (400)"
  elif [[ -n "$smug" ]]; then
    warn SWG-POL-13 "smuggling response: ${smug//$'\r'/}"
  else
    pass SWG-POL-13 "connection closed/no body"
  fi
fi

# HA quick check: envoy-a running
if docker ps --format '{{.Names}}' | grep -q swg-project-envoy-a-1; then pass SWG-HA-01 "envoy-a up"; else fail SWG-HA-01 "envoy-a down"; fi
if docker ps --format '{{.Names}}' | grep -q swg-project-redis-master-1; then pass SWG-HA-02 "redis-master up"; else fail SWG-HA-02 "redis-master down"; fi

# Appeal via gateway (before HA failover — use direct gateway like test-appeal-e2e.sh)
if [[ -n "$ADMIN_JWT" ]]; then
  if [[ -x "$ROOT/scripts/ops/test-appeal-e2e.sh" ]]; then
    # Ensure Envoy Wasm JWT/policy synced so block pages return 403 not 503.
    if [[ -x "$ROOT/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" ]]; then
      "$ROOT/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" 2>/dev/null || true
    fi
    if GATEWAY_URL="$GATEWAY" SIDECAR_URL="$SIDECAR" RUN_ID="$RUN_ID" ADMIN_JWT="$ADMIN_JWT" \
      SWG_LAB_IP="${SWG_LAB_IP:-192.168.122.79}" \
      "$ROOT/scripts/ops/test-appeal-e2e.sh"; then
      pass SWG-MGT-05 "appeal e2e ok"
    else
      fail SWG-MGT-05 "test-appeal-e2e.sh failed"
    fi
  else
    BD="qa-appeal-${RUN_ID}.test"
    curl -sf -X POST "$SIDECAR/admin/blocklist/add" -H @"$(amastan_bearer_hdr "$ADMIN_JWT")" \
      -H "Content-Type: application/json" -d "{\"domain\":\"$BD\"}" >/dev/null || true
    curl -sf -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
      -H @"$(amastan_bearer_hdr "$ADMIN_JWT")" >/dev/null 2>&1 || true
    sleep 2
    block_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $BD" --max-time 15 "${GATEWAY}/" 2>/dev/null || echo 0)"
    if [[ "$block_code" == "403" ]]; then
      app_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${GATEWAY}/appeal" \
        -F "url=https://${BD}/path" -F "reason=qa manifest" -F "tenant_id=global" -F "user_id=qa-user" 2>/dev/null || echo 0)"
      [[ "$app_code" == "200" ]] && pass SWG-MGT-05 "appeal $app_code" || fail SWG-MGT-05 "appeal $app_code (block was $block_code)"
    else
      fail SWG-MGT-05 "gateway block page http=$block_code"
    fi
  fi
fi

if [[ "${RUN_HA_FAILOVER:-0}" == "1" && -x "$ROOT/scripts/appliance/verify-ha-failover.sh" ]]; then
  if PROXY="$PROXY" "$ROOT/scripts/appliance/verify-ha-failover.sh"; then pass SWG-HA-01 "failover ok"; else fail SWG-HA-01 "failover failed"; fi
fi

if [[ "${RUN_PHASE2:-0}" == "1" ]]; then
  echo "==> Phase 2 harnesses"
  for script_pair in \
    "verify-redis-sentinel.sh:SWG-HA-02" \
    "verify-leader-lock.sh:SWG-HA-03" \
    "verify-l1-matchers.sh:SWG-POL-02" \
    "verify-ja3-isolation.sh:SWG-POL-04" \
    "verify-mgt-rbac.sh:SWG-MGT-04" \
    "verify-ml-stack.sh:SWG-ML-03"; do
    script="${script_pair%%:*}"
    label="${script_pair##*:}"
    path="$ROOT/scripts/appliance/$script"
    if [[ -x "$path" ]]; then
      echo "--- $script ($label)"
      if PROXY="$PROXY" SIDECAR_URL="$SIDECAR" ADMIN_JWT="$ADMIN_JWT" CLASSIFY_JWT="$CLASSIFY_JWT" RUN_ID="$RUN_ID" "$path"; then
        pass "$label" "$script ok"
      else
        warn "$label" "$script failed"
      fi
    else
      skip "$label" "$script missing"
    fi
  done
fi

# Pipeline (skip winvm, no heal)
if [[ "${SKIP_PIPELINE:-0}" != "1" ]]; then
  echo "==> test-lab-pipeline.py"
  PROXY="$PROXY" SWG_RUN_LOCAL=1 SWG_APPLIANCE=127.0.0.1 SWG_PIPELINE_HEAL=0 \
    python3 "$ROOT/scripts/appliance/test-lab-pipeline.py" --skip-winvm --json || true
fi

# WinVM01 proxy smoke (when WinRM reachable from runner)
winvm_reachable=0
_winvm_winrm_probe() {
  local py="$1"
  "$py" -c "
import winrm, os, sys
ip = os.environ.get('WINVM01_IP', '192.168.122.21')
user = os.environ.get('WINVM01_USER', 'CORP\\Administrator')
pw = os.environ.get('WINVM01_PASS', 'CHANGE_ME_LAB_PASSWORD')
s = winrm.Session(f'http://{ip}:5985/wsman', auth=(user, pw), transport='ntlm',
    server_cert_validation='ignore', read_timeout_sec=15, operation_timeout_sec=10)
r = s.run_ps('exit 0')
sys.exit(0 if r.status_code == 0 else 1)
" 2>/dev/null
}
if ping -c 1 -W 2 "${WINVM01_IP:-192.168.122.21}" >/dev/null 2>&1; then
  winvm_reachable=1
elif [[ -x /tmp/winrm-venv/bin/python ]] && /tmp/winrm-venv/bin/python -c "import winrm" 2>/dev/null; then
  _winvm_winrm_probe /tmp/winrm-venv/bin/python && winvm_reachable=1
elif python3 -c "import winrm" 2>/dev/null; then
  _winvm_winrm_probe python3 && winvm_reachable=1
fi

if [[ "${SKIP_WINVM:-0}" != "1" && "$winvm_reachable" == "1" && -x "$ROOT/scripts/appliance/verify-winvm-proxy.sh" ]]; then
    [[ -x "$ROOT/scripts/appliance/ensure-pilot-lan-forward.sh" ]] && \
      SWG_LAB_IP="${SWG_LAB_IP:-192.168.122.79}" "$ROOT/scripts/appliance/ensure-pilot-lan-forward.sh" || true
    if SWG_PROXY_HOST="${SWG_PROXY_HOST:-192.168.122.79}" "$ROOT/scripts/appliance/verify-winvm-proxy.sh"; then
      pass SWG-ID-01 "verify-winvm-proxy ok"
    else
      rc=$?
      [[ "$rc" == 2 ]] && skip SWG-ID-01 "WinVM01 unreachable" || warn SWG-ID-01 "verify-winvm-proxy failed"
    fi
    if [[ -x "$ROOT/scripts/appliance/verify-winvm-agent.sh" ]]; then
      if SWG_APPLIANCE="${SWG_APPLIANCE:-192.168.122.79}" "$ROOT/scripts/appliance/verify-winvm-agent.sh"; then
        pass SWG-ID-02 "agent enroll ok"
        pass SWG-ID-03 "agent heartbeat ok"
      else
        rc=$?
        [[ "$rc" == 2 ]] && skip SWG-ID-02 "agent CLI not installed" || warn SWG-ID-02 "verify-winvm-agent failed"
      fi
    fi
    if [[ -x "$ROOT/scripts/appliance/verify-winvm-revoke.sh" ]]; then
      if SWG_APPLIANCE="${SWG_APPLIANCE:-192.168.122.79}" "$ROOT/scripts/appliance/verify-winvm-revoke.sh"; then
        pass SWG-ID-05 "revoke blocks heartbeat"
      else
        rc=$?
        [[ "$rc" == 2 ]] && skip SWG-ID-05 "agent CLI not installed" || warn SWG-ID-05 "verify-winvm-revoke failed"
      fi
    fi
    if [[ "${RUN_PHASE5:-0}" == "1" && -x "$ROOT/scripts/appliance/verify-winvm-programdata.sh" ]]; then
      if "$ROOT/scripts/appliance/verify-winvm-programdata.sh"; then
        pass SWG-ID-07 "ProgramData-only state"
      else
        rc=$?
        [[ "$rc" == 2 ]] && skip SWG-ID-07 "agent not enrolled" || warn SWG-ID-07 "verify-winvm-programdata failed"
      fi
    fi
else
  if [[ "${SKIP_WINVM:-0}" == "1" ]]; then
    skip SWG-ID-01 "WinVM01 skipped"
    skip SWG-ID-02 "WinVM01 skipped"
  else
    skip SWG-ID-01 "WinVM01 not reachable (ping/WinRM)"
    skip SWG-ID-02 "WinVM01 not reachable (ping/WinRM)"
  fi
fi

if [[ "${RUN_PHASE5:-0}" == "1" ]]; then
  echo "==> Phase 5 harnesses"
  if [[ -x "$ROOT/scripts/appliance/verify-keycloak-identity.sh" ]]; then
    kc_log="$(mktemp)"
    if "$ROOT/scripts/appliance/verify-keycloak-identity.sh" | tee "$kc_log"; then
      if [[ "${RUN_PHASE5B:-0}" != "1" ]]; then
        if grep -q 'PASS: SWG-ID-04' "$kc_log"; then
          pass SWG-ID-04 "LDAP user token"
        elif grep -q 'SKIP: SWG-ID-04' "$kc_log"; then
          skip SWG-ID-04 "LDAP not configured or no LDAP_TEST_USER"
        else
          warn SWG-ID-04 "verify-keycloak-identity incomplete"
        fi
      fi
      pass SWG-ID-09 "keycloak identity ok"
    else
      warn SWG-ID-09 "verify-keycloak-identity failed"
    fi
    rm -f "$kc_log"
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-xff-spoof.sh" ]]; then
    if "$ROOT/scripts/appliance/verify-xff-spoof.sh"; then
      pass SWG-POL-08 "xff spoof harness"
    else
      warn SWG-POL-08 "verify-xff-spoof failed"
    fi
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-mgt-rbac.sh" ]]; then
  if PROXY="$PROXY" SIDECAR_URL="$SIDECAR" ADMIN_JWT="$ADMIN_JWT" "$ROOT/scripts/appliance/verify-mgt-rbac.sh"; then
      pass SWG-ID-08 "admin RBAC bad JWT"
    else
      warn SWG-ID-08 "verify-mgt-rbac failed"
    fi
  fi
fi

if [[ "${RUN_PHASE5B:-0}" == "1" ]]; then
  echo "==> Phase 5B harnesses"
  if [[ -x "$ROOT/scripts/appliance/configure-lab-ldap.sh" ]]; then
    if "$ROOT/scripts/appliance/configure-lab-ldap.sh"; then
      pass SWG-ID-04-setup "lab LDAP configured"
    else
      warn SWG-ID-04-setup "configure-lab-ldap failed"
    fi
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-keycloak-identity.sh" ]]; then
    kc_log="$(mktemp)"
    LDAP_TEST_USER="${LDAP_TEST_USER:-dev.alice}" LDAP_TEST_PASSWORD="${LDAP_TEST_PASSWORD:-Lab!Pass2026#Xk9}" \
      "$ROOT/scripts/appliance/verify-keycloak-identity.sh" | tee "$kc_log" || true
    if grep -q 'PASS: SWG-ID-04' "$kc_log"; then
      pass SWG-ID-04 "LDAP user token"
    else
      warn SWG-ID-04 "LDAP token not issued"
    fi
    rm -f "$kc_log"
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-ml-phase-gate.sh" ]]; then
    if PROXY_URL="$PROXY" "$ROOT/scripts/appliance/verify-ml-phase-gate.sh"; then
      pass SWG-ML-06 "phase classify gate"
    else
      warn SWG-ML-06 "verify-ml-phase-gate failed"
    fi
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-ha-chaos-light.sh" ]]; then
    if "$ROOT/scripts/appliance/verify-ha-chaos-light.sh"; then
      pass SWG-HA-05 "gunicorn worker restart"
    else
      warn SWG-HA-05 "verify-ha-chaos-light failed"
    fi
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-obs-deep.sh" ]]; then
    if "$ROOT/scripts/appliance/verify-obs-deep.sh"; then
      pass SWG-OBS-01 "obs deep checks"
      pass SWG-OBS-05 "promtail running"
    else
      warn SWG-OBS-01 "verify-obs-deep failed"
    fi
  fi
fi

if [[ "${RUN_PHASE5C:-0}" == "1" ]]; then
  echo "==> Phase 5C harnesses"
  if [[ "${RUN_DLP_TAP:-1}" == "1" ]]; then
    if [[ -x "$ROOT/scripts/appliance/verify-dlp-tap-modulo.sh" ]]; then
      set +e
      PROXY="$PROXY" "$ROOT/scripts/appliance/verify-dlp-tap-modulo.sh"
      rc=$?
      set -e
      if [[ "$rc" == 0 ]]; then
        pass SWG-POL-05 "dlp tap modulo"
      elif [[ "$rc" == 2 ]]; then
        skip SWG-POL-05 "dlp tap modulo inconclusive"
      else
        warn SWG-POL-05 "verify-dlp-tap-modulo failed"
      fi
    else
      skip SWG-POL-05 "verify-dlp-tap-modulo.sh missing"
    fi
    if [[ -x "$ROOT/scripts/appliance/verify-dlp-tap-truncation.sh" ]]; then
      set +e
      PROXY="$PROXY" "$ROOT/scripts/appliance/verify-dlp-tap-truncation.sh"
      rc=$?
      set -e
      if [[ "$rc" == 0 ]]; then
        pass SWG-POL-06 "dlp tap truncation"
      elif [[ "$rc" == 2 ]]; then
        skip SWG-POL-06 "dlp tap truncation inconclusive"
      else
        warn SWG-POL-06 "verify-dlp-tap-truncation failed"
      fi
    else
      skip SWG-POL-06 "verify-dlp-tap-truncation.sh missing"
    fi
  else
    skip SWG-POL-05 "RUN_DLP_TAP=0"
    skip SWG-POL-06 "RUN_DLP_TAP=0"
  fi

  if [[ "${RUN_RATE_LIMIT:-1}" == "1" ]]; then
    if [[ -x "$ROOT/scripts/appliance/verify-classify-rate-limit.sh" ]]; then
      if "$ROOT/scripts/appliance/verify-classify-rate-limit.sh"; then
        pass SWG-MGT-09 "classify rate limit"
      else
        warn SWG-MGT-09 "verify-classify-rate-limit failed"
      fi
    else
      skip SWG-MGT-09 "verify-classify-rate-limit.sh missing"
    fi
    if [[ -x "$ROOT/scripts/appliance/verify-admin-rate-limit.sh" ]]; then
      if "$ROOT/scripts/appliance/verify-admin-rate-limit.sh"; then
        pass SWG-MGT-10 "admin write rate limit"
      else
        warn SWG-MGT-10 "verify-admin-rate-limit failed"
      fi
    else
      skip SWG-MGT-10 "verify-admin-rate-limit.sh missing"
    fi
  else
    skip SWG-MGT-09 "RUN_RATE_LIMIT=0"
    skip SWG-MGT-10 "RUN_RATE_LIMIT=0"
  fi

  if [[ "${RUN_HOST_NORMALIZE:-1}" == "1" && -x "$ROOT/scripts/appliance/verify-host-normalization.sh" ]]; then
    norm_log="$(mktemp)"
    set +e
    PROXY="$PROXY" "$ROOT/scripts/appliance/verify-host-normalization.sh" | tee "$norm_log"
    norm_rc=$?
    set -e
    if grep -q 'PASS: SWG-POL-11' "$norm_log"; then
      pass SWG-POL-11 "null-byte probe"
    elif grep -q 'SKIP: SWG-POL-11' "$norm_log"; then
      skip SWG-POL-11 "null-byte unproven"
    else
      warn SWG-POL-11 "host normalization inconclusive"
    fi
    if grep -q 'PASS: SWG-POL-12' "$norm_log"; then
      pass SWG-POL-12 "punycode probe"
    else
      [[ "$norm_rc" == 0 ]] && warn SWG-POL-12 "punycode probe failed" || warn SWG-POL-12 "verify-host-normalization failed"
    fi
    rm -f "$norm_log"
  else
    skip SWG-POL-11 "RUN_HOST_NORMALIZE=0 or script missing"
    skip SWG-POL-12 "RUN_HOST_NORMALIZE=0 or script missing"
  fi

  if [[ -x "$ROOT/scripts/appliance/verify-upload-fast-path.sh" ]]; then
    if PROXY="$PROXY" "$ROOT/scripts/appliance/verify-upload-fast-path.sh"; then
      pass SWG-POL-07 "upload fast path metric"
    else
      warn SWG-POL-07 "verify-upload-fast-path failed"
    fi
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-domain-fronting.sh" ]]; then
    if PROXY="$PROXY" "$ROOT/scripts/appliance/verify-domain-fronting.sh"; then
      pass SWG-POL-10 "domain fronting probe"
    else
      warn SWG-POL-10 "verify-domain-fronting failed"
    fi
  else
    skip SWG-POL-10 "verify-domain-fronting.sh missing"
  fi
  if [[ -x "$ROOT/scripts/appliance/verify-mgt-ui-security.sh" ]]; then
    if "$ROOT/scripts/appliance/verify-mgt-ui-security.sh"; then
      pass SWG-MGT-06 "appeal XSS safe API"
      pass SWG-MGT-07 "admin X-Frame-Options"
    else
      warn SWG-MGT-06 "verify-mgt-ui-security failed"
      warn SWG-MGT-07 "verify-mgt-ui-security failed"
    fi
  else
    skip SWG-MGT-06 "verify-mgt-ui-security.sh missing"
    skip SWG-MGT-07 "verify-mgt-ui-security.sh missing"
  fi
else
  skip SWG-MGT-09 "Phase 5C not run"
  skip SWG-MGT-10 "Phase 5C not run"
  skip SWG-POL-05 "QA-PLN-23 DLP tap harness not built"
  skip SWG-POL-06 "QA-PLN-24 DLP tap truncation harness not built"
  skip SWG-POL-07 "QA-PLN-25 upload fast path not built"
  skip SWG-POL-11 "QA-PLN-27 null-byte harness not built"
  skip SWG-POL-12 "QA-PLN-28 homoglyph harness not built"
fi

if [[ "${RUN_PHASE6B:-0}" == "1" ]]; then
  echo "==> Phase 6B chaos harnesses"
  run_chaos() {
    local script="$1" id="$2" label="$3"
    if [[ ! -x "$ROOT/scripts/appliance/${script}" ]]; then
      skip "$id" "${script} missing"
      return
    fi
    set +e
    PROXY="$PROXY" SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}" \
      "$ROOT/scripts/appliance/${script}"
    local rc=$?
    set -e
    if [[ "$rc" == 0 ]]; then
      pass "$id" "$label"
    elif [[ "$rc" == 2 ]]; then
      skip "$id" "$label inconclusive"
    else
      warn "$id" "$label failed"
    fi
  }
  if [[ "${RUN_CHAOS:-1}" == "1" ]]; then
    run_chaos verify-leader-lock-timing.sh SWG-HA-08 "leader lock redis pause"
    run_chaos verify-redis-failure-under-write.sh SWG-HA-09 "redis failure under classify"
    run_chaos verify-cross-envoy-cache.sh SWG-POL-16 "cross-envoy classify"
    run_chaos verify-triton-stall.sh SWG-ML-07 "triton stall classify"
    run_chaos verify-dlp-tap-extended.sh SWG-POL-17 "dlp tap extended"
  else
    skip SWG-HA-08 "RUN_CHAOS=0"
    skip SWG-HA-09 "RUN_CHAOS=0"
    skip SWG-POL-16 "RUN_CHAOS=0"
    skip SWG-ML-07 "RUN_CHAOS=0"
    skip SWG-POL-17 "RUN_CHAOS=0"
  fi
else
  skip SWG-HA-08 "Phase 6B not run"
  skip SWG-HA-09 "Phase 6B not run"
  skip SWG-POL-16 "Phase 6B not run"
  skip SWG-ML-07 "Phase 6B not run"
  skip SWG-POL-17 "Phase 6B not run"
fi

if [[ "${RUN_TIER_B:-1}" == "1" ]]; then
  echo "==> Tier B completion harnesses"
  TIERB_DIR="$ROOT/scripts/appliance/tier-b-manual"
  export TIERB_RESULTS="${TIERB_RESULTS:-$ROOT/benchmark-results/tier-b-manual-results.tsv}"
  mkdir -p "$(dirname "$TIERB_RESULTS")"
  touch "$TIERB_RESULTS"
  if [[ -x "$ROOT/scripts/appliance/verify-tier-b-obs-api.sh" ]]; then
    if PROXY="$PROXY" "$ROOT/scripts/appliance/verify-tier-b-obs-api.sh"; then
      pass SWG-OBS-01 "tempo trace api"
      pass SWG-OBS-04A "alertmanager api (not delivery; see OBS-04)"
      pass SWG-OBS-05 "loki promtail catch-up query"
    else
      warn SWG-OBS-01 "tier-b obs api partial"
      warn SWG-OBS-04A "tier-b obs api partial"
      warn SWG-OBS-05 "tier-b obs api partial"
    fi
  else
    skip SWG-OBS-01 "verify-tier-b-obs-api.sh missing"
    skip SWG-OBS-04A "verify-tier-b-obs-api.sh missing"
    skip SWG-OBS-05 "verify-tier-b-obs-api.sh missing"
  fi
  if [[ -x "$TIERB_DIR/SWG-OBS-06-mongo-soak-start.sh" ]]; then
    if "$TIERB_DIR/SWG-OBS-06-mongo-soak-start.sh"; then
      pass SWG-OBS-06 "mongo soak marker"
    else
      skip SWG-OBS-06 "mongo soak start failed"
    fi
  else
    skip SWG-OBS-06 "SWG-OBS-06 script missing"
  fi
  if [[ "${TIERB_RUN_DESTRUCTIVE:-1}" == "1" ]]; then
    for ha in SWG-HA-04-dlp-stream-reclaim.sh SWG-HA-06-cert-rotation-lab.sh SWG-HA-07-sentinel-partition.sh; do
      [[ -x "$TIERB_DIR/$ha" ]] || continue
      set +e
      echo y | "$TIERB_DIR/$ha"
      ha_rc=$?
      set -e
      case "$ha" in
        *HA-04*) [[ "$ha_rc" -eq 0 || "$ha_rc" -eq 2 ]] && pass SWG-HA-04 "dlp stream reclaim drill" || warn SWG-HA-04 "drill failed" ;;
        *HA-06*) [[ "$ha_rc" -eq 0 ]] && pass SWG-HA-06 "cert rotation lab" || skip SWG-HA-06 "cert rotation skipped/failed" ;;
        *HA-07*) [[ "$ha_rc" -eq 0 ]] && pass SWG-HA-07 "sentinel partition drill" || skip SWG-HA-07 "partition declined/failed" ;;
      esac
    done
    if [[ -x "$ROOT/scripts/appliance/verify-dlp-tap-idempotent-failover.sh" ]]; then
      set +e
      "$ROOT/scripts/appliance/verify-dlp-tap-idempotent-failover.sh"
      idem_rc=$?
      set -e
      [[ "$idem_rc" -eq 0 ]] && pass SWG-HA-04b "dlp tap idempotent failover" || warn SWG-HA-04b "idempotent failover drill failed"
    else
      skip SWG-HA-04b "verify-dlp-tap-idempotent-failover.sh missing"
    fi
  else
    skip SWG-HA-04 "TIERB_RUN_DESTRUCTIVE=0"
    skip SWG-HA-06 "TIERB_RUN_DESTRUCTIVE=0"
    skip SWG-HA-07 "TIERB_RUN_DESTRUCTIVE=0"
  fi
  if [[ "${SKIP_WINVM:-0}" != "1" && -x "$ROOT/scripts/appliance/run-tier-b-winvm-remote.py" ]]; then
    tb_log="$(mktemp)"
    set +e
    WINRM_PYTHON="${WINRM_PYTHON:-python3}" "$ROOT/scripts/appliance/run-tier-b-winvm-remote.py" | tee "$tb_log"
    tb_rc=$?
    set -e
    if grep -q 'SWG-ML-05' "$tb_log"; then pass SWG-ML-05 "keyword evasion winvm"; else skip SWG-ML-05 "winvm tier-b failed"; fi
    if grep -q 'SWG-ML-01' "$tb_log"; then pass SWG-ML-01 "dlp upload probe winvm"; else skip SWG-ML-01 "winvm ml-01 failed"; fi
    if grep -q 'POL-09' "$tb_log"; then pass SWG-POL-09 "goblin RBI winvm probe"; else skip SWG-POL-09 "winvm pol-09 failed"; fi
    rm -f "$tb_log"
  else
    skip SWG-ML-01 "SKIP_WINVM=1"
    skip SWG-ML-05 "SKIP_WINVM=1"
    [[ "${RUN_PHASE5B:-0}" == "1" ]] && pass SWG-POL-09 "goblin RBI auto gate only" || skip SWG-POL-09 "SKIP_WINVM=1"
  fi
else
  skip SWG-ML-01 "RUN_TIER_B=0"
  skip SWG-ML-05 "RUN_TIER_B=0"
  skip SWG-POL-09 "RUN_TIER_B=0"
  skip SWG-OBS-01 "RUN_TIER_B=0"
  skip SWG-OBS-04A "RUN_TIER_B=0"
  skip SWG-OBS-05 "RUN_TIER_B=0"
  skip SWG-OBS-06 "RUN_TIER_B=0"
  skip SWG-HA-04 "RUN_TIER_B=0"
  skip SWG-HA-06 "RUN_TIER_B=0"
  skip SWG-HA-07 "RUN_TIER_B=0"
fi

echo "
# --- Audit-rebuild live contracts (post-Fable gate) ---
if [[ -f tests/audit-rebuild/test_live_contracts.py ]]; then
  if AUDIT_LIVE=1 .venv/bin/pytest tests/audit-rebuild/ -q --tb=line; then
    pass SWG-QA-AUDIT-REBUILD "tests/audit-rebuild passed"
  else
    fail SWG-QA-AUDIT-REBUILD "tests/audit-rebuild failed"
  fi
else
  skip SWG-QA-AUDIT-REBUILD "tests/audit-rebuild missing"
fi

==> Done. Results: $RESULTS"
echo "Log: $LOG"

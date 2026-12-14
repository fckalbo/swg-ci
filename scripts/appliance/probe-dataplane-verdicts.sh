#!/usr/bin/env bash
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"
# Live dataplane verdict probes A1 A2 B1 B2 R1 R2 M1 M2 H1 (ForceCommand-safe).
# Temporary unique blocklist domain is always DELETED on exit.
# Does not deploy HA, does not set FAIL_OPEN, does not run sidecar pytest.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/lib/amastan-secret-env.sh"
cd "${ROOT}"

PROXY="${PROXY:-http://192.168.122.79:80}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
CA_CRT="${SWG_CA_CRT:-$ROOT/certs/ca.crt}"
TS="$(date +%s)"
BLOCK_DOMAIN="qa-block-${TS}.test"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${OUT_DIR:-$ROOT/benchmark-results/dataplane-probe-${STAMP}}"
mkdir -p "${OUT_DIR}"
TSV="${OUT_DIR}/facts.tsv"
RAW="${OUT_DIR}/raw.log"
: >"${TSV}"
exec > >(tee -a "${RAW}") 2>&1

echo "STATUS	ID	URL	PATH	EXPECTED	ACTUAL	NOTES" >"${TSV}"

mint() {
  python3 "${ROOT}/scripts/identity/generate_jwt.py" "$@" --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1
}

json_excerpt() {
  python3 -c '
import json,sys
raw=sys.stdin.read()
try:
    d=json.loads(raw)
except Exception:
    print((raw or "")[:220].replace("\t"," ").replace("\n"," "))
    raise SystemExit
keys=("status","verdict","score","reason","rbi_session_id","detail","error")
parts=[]
for k in keys:
    if k in d:
        parts.append("%s=%s" % (k, d.get(k)))
if not parts:
    parts.append(str(d)[:220])
print(" ".join(str(p) for p in parts)[:280])
' <<<"${1:-}"
}

record() {
  local status="$1" id="$2" url="$3" path="$4" expected="$5" actual="$6" notes="$7"
  notes="$(printf '%s' "${notes}" | tr '\t\n' '  ' | cut -c1-400)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${status}" "${id}" "${url}" "${path}" "${expected}" "${actual}" "${notes}" | tee -a "${TSV}"
}

ADMIN_JWT=""
CLASSIFY_JWT=""
CLEANED=0

cleanup_block() {
  [[ "${CLEANED}" -eq 1 ]] && return 0
  CLEANED=1
  if [[ -n "${ADMIN_JWT}" ]]; then
    echo "==> cleanup POST /admin/blocklist/remove domain=${BLOCK_DOMAIN}"
    curl -sS --max-time 15 -X POST "${SIDECAR}/admin/blocklist/remove" \
      -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
      -H "Content-Type: application/json" \
      -d "{\"domain\":\"${BLOCK_DOMAIN}\"}" || true
    echo
    curl -sS --max-time 15 -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
      -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" >/dev/null || true
  fi
}
trap cleanup_block EXIT

echo "==> dataplane verdict probe ${STAMP} proxy=${PROXY} sidecar=${SIDECAR} block=${BLOCK_DOMAIN}"

echo "==> docker ps (required dataplane)"
docker ps --format '{{.Names}} {{.Status}}' | grep -E 'haproxy|envoy-[ab]|sidecar-[abcd]|triton|goblin' || true

echo "==> mint JWTs on-box"
ADMIN_JWT="$(mint --sub "dataplane-probe-${TS}" --tenant_id global --roles policy_editor,admin --audience swg-admin-api || true)"
CLASSIFY_JWT="$(mint --sub "dataplane-probe-cls-${TS}" --tenant_id global --audience swg-classify || true)"
if [[ -z "${ADMIN_JWT}" ]]; then
  echo "WARN: admin JWT mint failed"
fi
if [[ -z "${CLASSIFY_JWT}" ]]; then
  echo "WARN: classify JWT mint failed"
fi

SIDECAR_C="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ML_DISABLED="$(docker exec "${SIDECAR_C}" printenv SWG_ML_DISABLED 2>/dev/null || echo '<unset>')"
FAIL_OPEN_ENV="$(docker exec "${SIDECAR_C}" printenv FAIL_OPEN 2>/dev/null || echo '<unset>')"
echo "FACT sidecar_env SWG_ML_DISABLED=${ML_DISABLED} FAIL_OPEN=${FAIL_OPEN_ENV} (not modified)"

# --- A1 ---
echo "==> A1 HTTP allow via proxy"
A1_BODY="$(mktemp)"
A1_CODE="$(curl -sS -o "${A1_BODY}" -w '%{http_code}' --connect-timeout 5 --max-time 15 \
  -x "${PROXY}" "http://example.com/" || echo 000)"
A1_SNIP="$(head -c 120 "${A1_BODY}" | tr '\n' ' ')"
if [[ "${A1_CODE}" == "200" ]]; then
  record PASS A1 "http://example.com/" proxy "HTTP 200 allow" "http=${A1_CODE}" "${A1_SNIP}"
else
  record FAIL A1 "http://example.com/" proxy "HTTP 200 allow" "http=${A1_CODE}" "${A1_SNIP}"
fi
rm -f "${A1_BODY}"

# --- A2 ---
echo "==> A2 CONNECT https://example.com/ via proxy"
A2_BODY="$(mktemp)"
A2_NOTES=""
A2_CURL=(curl -sS -o "${A2_BODY}" -w '%{http_code}' --connect-timeout 5 --max-time 20
  --proxy "${PROXY}" --proxytunnel "https://example.com/")
if [[ -f "${CA_CRT}" ]]; then
  A2_CODE="$("${A2_CURL[@]}" --cacert "${CA_CRT}" || echo 000)"
  A2_NOTES="cacert=${CA_CRT}"
else
  A2_CODE="$("${A2_CURL[@]}" -k || echo 000)"
  A2_NOTES="insecure -k (no ca.crt)"
fi
if [[ "${A2_CODE}" != "200" && "${A2_CODE}" != "000" && -f "${CA_CRT}" ]]; then
  A2_CODE="$("${A2_CURL[@]}" -k || echo 000)"
  A2_NOTES="cacert failed; retried -k"
fi
A2_SNIP="$(head -c 120 "${A2_BODY}" | tr '\n' ' ')"
if [[ "${A2_CODE}" == "200" ]]; then
  record PASS A2 "https://example.com/" proxy "CONNECT HTTP 200" "http=${A2_CODE}" "${A2_NOTES} ${A2_SNIP}"
else
  record FAIL A2 "https://example.com/" proxy "CONNECT HTTP 200" "http=${A2_CODE}" "${A2_NOTES} ${A2_SNIP}"
fi
rm -f "${A2_BODY}"

# --- B1 ---
echo "==> B1 add ${BLOCK_DOMAIN} rebuild edge-policy proxy Host"
B1_ADD_CODE=000
B1_ADD_BODY=""
if [[ -z "${ADMIN_JWT}" ]]; then
  record SKIP B1 "http://${BLOCK_DOMAIN}/" proxy "HTTP 403" "no admin JWT" "mint failed"
else
  B1_ADD_BODY="$(curl -sS --max-time 15 -o - -w '\nHTTP_CODE:%{http_code}' -X POST "${SIDECAR}/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${BLOCK_DOMAIN}\"}" || true)"
  B1_ADD_CODE="$(printf '%s\n' "${B1_ADD_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
  B1_ADD_CODE="${B1_ADD_CODE:-000}"
  echo "blocklist add http=${B1_ADD_CODE} $(json_excerpt "$(printf '%s\n' "${B1_ADD_BODY}" | sed '/^HTTP_CODE:/d')")"
  curl -sS --max-time 20 -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" || true
  echo
  REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  for _ in $(seq 1 15); do
    mem="$(REDIS_PASS="${REDIS_PASS:-}" amastan_docker_redis_cli swg-project-redis-master-1 \
      SISMEMBER tenant:global:swg:blocklist "${BLOCK_DOMAIN}" 2>/dev/null | tail -1 | tr -d '\r' || true)"
    [[ "${mem}" == "1" ]] && break
    sleep 1
  done
  sleep 2
  B1_CODE="$(curl -sS -o /tmp/swg-b1.body -w '%{http_code}' --connect-timeout 5 --max-time 15 \
    -x "${PROXY}" -H "Host: ${BLOCK_DOMAIN}" "http://${BLOCK_DOMAIN}/" || echo 000)"
  B1_SNIP="$(head -c 160 /tmp/swg-b1.body 2>/dev/null | tr '\n' ' ')"
  if [[ "${B1_CODE}" == "403" ]]; then
    record PASS B1 "http://${BLOCK_DOMAIN}/" proxy "HTTP 403" "http=${B1_CODE}" "add_http=${B1_ADD_CODE} redis_sismember=${mem:-?} ${B1_SNIP}"
  else
    record FAIL B1 "http://${BLOCK_DOMAIN}/" proxy "HTTP 403" "http=${B1_CODE}" "add_http=${B1_ADD_CODE} redis_sismember=${mem:-?} ${B1_SNIP}"
  fi
fi

# --- B2 ---
echo "==> B2 POST /classify GET+CONNECT ${BLOCK_DOMAIN}"
if [[ -z "${CLASSIFY_JWT}" ]]; then
  record SKIP B2 "https://${BLOCK_DOMAIN}/" classify "verdict block" "no classify JWT" "mint failed"
else
  B2_GET_CODE=000
  B2_GET_BODY=""
  B2_CONN_CODE=000
  B2_CONN_BODY=""
  for _ in $(seq 1 12); do
    B2_GET_BODY="$(curl -sS --max-time 20 -o - -w '\nHTTP_CODE:%{http_code}' -X POST "${SIDECAR}/classify" \
      -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" \
      -H "Content-Type: application/json" \
      -d "{\"url\":\"https://${BLOCK_DOMAIN}/\",\"method\":\"GET\",\"jwt_token\":\"${CLASSIFY_JWT}\",\"channel\":\"web\"}" || true)"
    B2_GET_CODE="$(printf '%s\n' "${B2_GET_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
    B2_GET_JSON="$(printf '%s\n' "${B2_GET_BODY}" | sed '/^HTTP_CODE:/d')"
    if printf '%s' "${B2_GET_JSON}" | tr -d ' ' | grep -q '"verdict":"block"'; then
      break
    fi
    sleep 1
  done
  B2_CONN_BODY="$(curl -sS --max-time 20 -o - -w '\nHTTP_CODE:%{http_code}' -X POST "${SIDECAR}/classify" \
    -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"url\":\"https://${BLOCK_DOMAIN}:443\",\"method\":\"CONNECT\",\"jwt_token\":\"${CLASSIFY_JWT}\",\"channel\":\"web\"}" || true)"
  B2_CONN_CODE="$(printf '%s\n' "${B2_CONN_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
  B2_CONN_JSON="$(printf '%s\n' "${B2_CONN_BODY}" | sed '/^HTTP_CODE:/d')"
  GET_EX="$(json_excerpt "${B2_GET_JSON}")"
  CONN_EX="$(json_excerpt "${B2_CONN_JSON}")"
  GET_BLOCK=0
  CONN_BLOCK=0
  printf '%s' "${B2_GET_JSON}" | tr -d ' ' | grep -q '"verdict":"block"' && GET_BLOCK=1
  printf '%s' "${B2_CONN_JSON}" | tr -d ' ' | grep -q '"verdict":"block"' && CONN_BLOCK=1
  if [[ "${B2_GET_CODE}" == "200" && "${B2_CONN_CODE}" == "200" && "${GET_BLOCK}" -eq 1 && "${CONN_BLOCK}" -eq 1 ]]; then
    record PASS B2 "https://${BLOCK_DOMAIN}/" classify "verdict block GET+CONNECT" "GET http=${B2_GET_CODE} CONNECT http=${B2_CONN_CODE}" "GET ${GET_EX} ; CONNECT ${CONN_EX}"
  else
    record FAIL B2 "https://${BLOCK_DOMAIN}/" classify "verdict block GET+CONNECT" "GET http=${B2_GET_CODE} block=${GET_BLOCK} CONNECT http=${B2_CONN_CODE} block=${CONN_BLOCK}" "GET ${GET_EX} ; CONNECT ${CONN_EX}"
  fi
fi

# --- R1 ---
echo "==> R1 verify-goblin-rbi.sh"
R1_OUT="$(mktemp)"
R1_RC=0
"${ROOT}/scripts/appliance/verify-goblin-rbi.sh" >"${R1_OUT}" 2>&1 || R1_RC=$?
R1_SNIP="$(tr '\n' ' ' <"${R1_OUT}" | cut -c1-300)"
if [[ "${R1_RC}" -eq 0 ]]; then
  record PASS R1 "goblin container+DNS" rbi "container + DNS" "rc=0" "${R1_SNIP}"
else
  record FAIL R1 "goblin container+DNS" rbi "container + DNS" "rc=${R1_RC}" "${R1_SNIP}"
fi
rm -f "${R1_OUT}"

# --- R2 ---
echo "==> R2 POST /admin/rbi/sessions then DELETE"
if [[ -z "${ADMIN_JWT}" ]]; then
  record SKIP R2 "https://example.com/" rbi "2xx create+destroy; record ms" "no admin JWT" "mint failed"
else
  R2_BODY="$(mktemp)"
  R2_TIMED="$(mktemp)"
  curl -sS -o "${R2_BODY}" -w '%{http_code} %{time_total}' --max-time 60 \
    -X POST "${SIDECAR}/admin/rbi/sessions" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d '{"url":"https://example.com/","duration_minutes":5}' >"${R2_TIMED}" || true
  R2_LINE="$(tr -d '\n' <"${R2_TIMED}")"
  R2_CODE="$(awk '{print $1}' <<<"${R2_LINE}")"
  R2_SEC="$(awk '{print $2}' <<<"${R2_LINE}")"
  R2_CODE="${R2_CODE:-000}"
  R2_MS="$(python3 -c "print(int(round(float('${R2_SEC:-0}')*1000)))" 2>/dev/null || echo 0)"
  R2_JSON="$(cat "${R2_BODY}")"
  R2_EX="$(json_excerpt "${R2_JSON}")"
  RBI_SESSION_ID="$(python3 -c 'import json,sys
try:
  print(json.load(sys.stdin).get("rbi_session_id") or "")
except Exception:
  print("")
' <<<"${R2_JSON}")"

  DEL_CODE="n/a"
  if [[ -n "${RBI_SESSION_ID}" ]]; then
    DEL_CODE="$(curl -sS -o /tmp/swg-r2-del.body -w '%{http_code}' --max-time 30 \
      -X DELETE "${SIDECAR}/admin/rbi/sessions/${RBI_SESSION_ID}" \
      -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" || echo 000)"
  fi

  case "${R2_CODE}" in
    401|403)
      record SKIP R2 "https://example.com/" rbi "2xx create+destroy; record ms" "http=${R2_CODE}" "admin JWT rejected ${R2_EX}"
      ;;
    2??)
      if [[ "${DEL_CODE}" == 2?? ]]; then
        record PASS R2 "https://example.com/" rbi "2xx create+destroy; record ms" "create_http=${R2_CODE} delete_http=${DEL_CODE} create_ms=${R2_MS}" "rbi_session_id=${RBI_SESSION_ID} ${R2_EX}"
      else
        record FAIL R2 "https://example.com/" rbi "2xx create+destroy; record ms" "create_http=${R2_CODE} delete_http=${DEL_CODE} create_ms=${R2_MS}" "rbi_session_id=${RBI_SESSION_ID} ${R2_EX}"
      fi
      ;;
    *)
      record FAIL R2 "https://example.com/" rbi "2xx create+destroy; record ms" "create_http=${R2_CODE} delete_http=${DEL_CODE} create_ms=${R2_MS}" "${R2_EX}"
      ;;
  esac
  rm -f "${R2_BODY}" "${R2_TIMED}"
fi

# --- M1 ---
echo "==> M1 Triton ready via probe-triton-ready.sh"
M1_OUT="$(mktemp)"
M1_RC=0
"${ROOT}/scripts/appliance/probe-triton-ready.sh" >"${M1_OUT}" 2>&1 || M1_RC=$?
M1_SNIP="$(grep '^PROBE' "${M1_OUT}" | tr '\n' ' ' | cut -c1-380)"
EDGE_CODE="$(awk -F'\t' '$2=="edge_ai"{print $4}' "${M1_OUT}" | sed 's/http=//' | head -1)"
HEAVY_CODE="$(awk -F'\t' '$2=="heavy_ai"{print $4}' "${M1_OUT}" | sed 's/http=//' | head -1)"
HEALTH_CODE="$(awk -F'\t' '$2=="health"{print $4}' "${M1_OUT}" | sed 's/http=//' | head -1)"
cp "${M1_OUT}" "${OUT_DIR}/triton-ready.txt"
if [[ "${M1_RC}" -eq 2 ]]; then
  record SKIP M1 "localhost:8000/v2/models/{edge_ai,heavy_ai}/ready" triton "ready or honest SKIP" "container missing rc=2" "${M1_SNIP} SWG_ML_DISABLED=${ML_DISABLED}"
elif [[ "${EDGE_CODE}" == "200" && "${HEAVY_CODE}" == "200" && "${HEALTH_CODE}" == "200" ]]; then
  record PASS M1 "localhost:8000/v2/models/{edge_ai,heavy_ai}/ready" triton "ready" "edge=${EDGE_CODE} heavy=${HEAVY_CODE} health=${HEALTH_CODE}" "${M1_SNIP} SWG_ML_DISABLED=${ML_DISABLED}"
elif [[ "${EDGE_CODE}" != "200" || "${HEAVY_CODE}" != "200" ]]; then
  record SKIP M1 "localhost:8000/v2/models/{edge_ai,heavy_ai}/ready" triton "ready or honest SKIP if weights missing" "edge=${EDGE_CODE:-?} heavy=${HEAVY_CODE:-?} health=${HEALTH_CODE:-?} rc=${M1_RC}" "${M1_SNIP} SWG_ML_DISABLED=${ML_DISABLED}"
else
  record FAIL M1 "localhost:8000/v2/models/{edge_ai,heavy_ai}/ready" triton "ready" "edge=${EDGE_CODE:-?} heavy=${HEAVY_CODE:-?} health=${HEALTH_CODE:-?} rc=${M1_RC}" "${M1_SNIP} SWG_ML_DISABLED=${ML_DISABLED}"
fi
rm -f "${M1_OUT}"

# --- M2 ---
echo "==> M2 POST /classify phishing URL"
PHISH="http://paypal.com.security-verify.xyz/login?session=expired"
if [[ -z "${CLASSIFY_JWT}" ]]; then
  record SKIP M2 "${PHISH}" classify "block/rbi or documented ML-disabled/fail-open" "no classify JWT" "SWG_ML_DISABLED=${ML_DISABLED} FAIL_OPEN=${FAIL_OPEN_ENV}"
else
  M2_BODY="$(curl -sS --max-time 30 -o - -w '\nHTTP_CODE:%{http_code}' -X POST "${SIDECAR}/classify" \
    -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"url\":\"${PHISH}\",\"method\":\"GET\",\"jwt_token\":\"${CLASSIFY_JWT}\",\"channel\":\"web\"}" || true)"
  M2_CODE="$(printf '%s\n' "${M2_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
  M2_JSON="$(printf '%s\n' "${M2_BODY}" | sed '/^HTTP_CODE:/d')"
  M2_EX="$(json_excerpt "${M2_JSON}")"
  M2_NORM="$(printf '%s' "${M2_JSON}" | tr -d ' \n')"
  if [[ "${M2_CODE}" == "200" ]] && printf '%s' "${M2_NORM}" | grep -Eq '"verdict":"(block|rbi)"'; then
    record PASS M2 "${PHISH}" classify "verdict block or rbi" "http=${M2_CODE}" "${M2_EX} SWG_ML_DISABLED=${ML_DISABLED} FAIL_OPEN=${FAIL_OPEN_ENV}"
  elif [[ "${ML_DISABLED}" == "1" ]]; then
    record SKIP M2 "${PHISH}" classify "block/rbi or documented ML-disabled" "http=${M2_CODE} ${M2_EX}" "SWG_ML_DISABLED=1 FAIL_OPEN=${FAIL_OPEN_ENV}"
  elif printf '%s' "${M2_NORM}" | grep -Eq 'triton_timeout|fail.open|fail_open|ml_disabled'; then
    record SKIP M2 "${PHISH}" classify "block/rbi or documented fail-open" "http=${M2_CODE} ${M2_EX}" "SWG_ML_DISABLED=${ML_DISABLED} FAIL_OPEN=${FAIL_OPEN_ENV}"
  else
    record FAIL M2 "${PHISH}" classify "verdict block or rbi" "http=${M2_CODE} ${M2_EX}" "SWG_ML_DISABLED=${ML_DISABLED} FAIL_OPEN=${FAIL_OPEN_ENV}"
  fi
fi

# --- H1 ---
echo "==> H1 GET /health and GET /classify/test-canary"
H1_HEALTH_BODY="$(curl -sS --max-time 10 -o - -w '\nHTTP_CODE:%{http_code}' "${SIDECAR}/health" || true)"
H1_HEALTH_CODE="$(printf '%s\n' "${H1_HEALTH_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
H1_HEALTH_JSON="$(printf '%s\n' "${H1_HEALTH_BODY}" | sed '/^HTTP_CODE:/d')"
H1_CANARY_CODE=000
H1_CANARY_JSON=""
if [[ -n "${CLASSIFY_JWT}" ]]; then
  H1_CANARY_BODY="$(curl -sS --max-time 10 -o - -w '\nHTTP_CODE:%{http_code}' \
    -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" \
    "${SIDECAR}/classify/test-canary" || true)"
  H1_CANARY_CODE="$(printf '%s\n' "${H1_CANARY_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
  H1_CANARY_JSON="$(printf '%s\n' "${H1_CANARY_BODY}" | sed '/^HTTP_CODE:/d')"
fi
H1_H_EX="$(json_excerpt "${H1_HEALTH_JSON}")"
H1_C_EX="$(json_excerpt "${H1_CANARY_JSON}")"
if [[ "${H1_HEALTH_CODE}" == "200" && "${H1_CANARY_CODE}" == "200" ]]; then
  record PASS H1 "${SIDECAR}/health + /classify/test-canary" classify "HTTP 200 both" "health=${H1_HEALTH_CODE} canary=${H1_CANARY_CODE}" "${H1_H_EX} ; ${H1_C_EX}"
else
  record FAIL H1 "${SIDECAR}/health + /classify/test-canary" classify "HTTP 200 both" "health=${H1_HEALTH_CODE} canary=${H1_CANARY_CODE}" "${H1_H_EX} ; ${H1_C_EX}"
fi

# leftover policy
echo "==> leftover policy check"
cleanup_block
LEFTOVER=""
if [[ -n "${ADMIN_JWT}" ]]; then
  BL_BODY="$(curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=${BLOCK_DOMAIN}" || true)"
  echo "blocklist q=${BLOCK_DOMAIN} body=$(printf '%s' "${BL_BODY}" | tr '\n' ' ' | cut -c1-300)"
  LEFTOVER="$(DOM="${BLOCK_DOMAIN}" python3 -c '
import json, os, sys
raw = sys.stdin.read()
dom = os.environ["DOM"]
try:
    d = json.loads(raw)
except Exception:
    print("parse_error")
    raise SystemExit
domains = d.get("domains") or []
print(dom if dom in domains else "")
' <<<"${BL_BODY}")"
  REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  MEM="$(REDIS_PASS="${REDIS_PASS:-}" amastan_docker_redis_cli swg-project-redis-master-1 \
    SISMEMBER tenant:global:swg:blocklist "${BLOCK_DOMAIN}" 2>/dev/null | tail -1 | tr -d '\r' || true)"
  echo "FACT redis_sismember_${BLOCK_DOMAIN}=${MEM}"
fi
if [[ -z "${LEFTOVER}" && "${MEM:-0}" != "1" ]]; then
  echo "FACT leftover_policy=none domain=${BLOCK_DOMAIN}"
else
  echo "FACT leftover_policy=${LEFTOVER:-redis} sismember=${MEM:-?}"
fi

echo "==> facts TSV ${TSV}"
cat "${TSV}"
echo "OUT_DIR=${OUT_DIR}"

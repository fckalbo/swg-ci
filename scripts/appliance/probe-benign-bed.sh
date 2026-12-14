#!/usr/bin/env bash
# Bulk benign-bed probe (~2000 good URLs). ForceCommand-safe.
# Temporary unique blocklist domain is always DELETED on exit.
# Does not deploy HA, does not set FAIL_OPEN, does not run sidecar pytest.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/lib/amastan-secret-env.sh"
cd "${ROOT}"

PROXY="${PROXY:-http://192.168.122.79:80}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
TS="$(date +%s)"
BLOCK_DOMAIN="qa-block-${TS}.test"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${1:-${OUT_DIR:-$ROOT/benchmark-results/dataplane-benign-bed-${STAMP}}}"
URLS_FILE="${URLS_FILE:-$OUT_DIR/urls.txt}"
BULK_PY="${ROOT}/scripts/appliance/probe-benign-bed-bulk.py"
CONTAINERS=(
  swg-project-haproxy-1
  swg-project-envoy-a-1
  swg-project-envoy-b-1
  swg-project-sidecar-a-1
  swg-project-sidecar-b-1
  swg-project-sidecar-c-1
  swg-project-sidecar-d-1
  swg-project-triton-1
)

mkdir -p "${OUT_DIR}"
RAW="${OUT_DIR}/raw.log"
exec > >(tee -a "${RAW}") 2>&1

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
keys=("status","verdict","score","reason","rbi_session_id","detail","error","version","block_count")
parts=[]
for k in keys:
    if k in d:
        parts.append("%s=%s" % (k, d.get(k)))
if not parts:
    parts.append(str(d)[:220])
print(" ".join(str(p) for p in parts)[:280])
' <<<"${1:-}"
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
    curl -sS --max-time 20 -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
      -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" >/dev/null || true
  fi
}
trap cleanup_block EXIT

echo "==> benign-bed ${STAMP} out=${OUT_DIR} proxy=${PROXY} sidecar=${SIDECAR} block=${BLOCK_DOMAIN}"

if [[ ! -f "${URLS_FILE}" ]]; then
  echo "ERROR: urls file missing: ${URLS_FILE}" >&2
  exit 1
fi
N_URLS="$(grep -c . "${URLS_FILE}" || true)"
echo "FACT n_urls=${N_URLS} urls_file=${URLS_FILE}"
cp -f "${URLS_FILE}" "${OUT_DIR}/urls.txt" 2>/dev/null || true

echo "==> A baseline docker ps"
docker ps --format '{{.Names}} {{.Status}}' | grep -E 'haproxy|envoy-[ab]|sidecar-[abcd]|triton' || true
docker inspect --format '{{.Name}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none/{{.State.Status}}{{end}}' \
  "${CONTAINERS[@]}" || true

echo "==> mint JWTs on-box (exp 240m)"
ADMIN_JWT="$(mint --sub "benign-bed-${TS}" --tenant_id global --roles policy_editor,admin --audience swg-admin-api --exp_minutes 240 || true)"
CLASSIFY_JWT="$(mint --sub "benign-bed-cls-${TS}" --tenant_id global --audience swg-classify --exp_minutes 240 || true)"
if [[ -z "${ADMIN_JWT}" || -z "${CLASSIFY_JWT}" ]]; then
  echo "ERROR: JWT mint failed admin=${#ADMIN_JWT} classify=${#CLASSIFY_JWT}" >&2
  exit 1
fi

SIDECAR_C="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ML_DISABLED="$(docker exec "${SIDECAR_C}" printenv SWG_ML_DISABLED 2>/dev/null || echo '<unset>')"
FAIL_OPEN_ENV="$(docker exec "${SIDECAR_C}" printenv FAIL_OPEN 2>/dev/null || echo '<unset>')"
echo "FACT sidecar_env SWG_ML_DISABLED=${ML_DISABLED} FAIL_OPEN=${FAIL_OPEN_ENV} (not modified)"
if [[ "${FAIL_OPEN_ENV}" != "false" && "${FAIL_OPEN_ENV}" != "0" && "${FAIL_OPEN_ENV}" != "<unset>" ]]; then
  echo "WARN: FAIL_OPEN is ${FAIL_OPEN_ENV}; leaving unchanged"
fi

echo "==> A GET /health"
H_BODY="$(curl -sS --max-time 10 -o - -w '\nHTTP_CODE:%{http_code}' "${SIDECAR}/health" || true)"
H_CODE="$(printf '%s\n' "${H_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
H_JSON="$(printf '%s\n' "${H_BODY}" | sed '/^HTTP_CODE:/d')"
echo "FACT health http=${H_CODE} $(json_excerpt "${H_JSON}")"
if [[ "${H_CODE}" != "200" ]]; then
  echo "ERROR: /health not 200" >&2
  exit 1
fi

echo "==> A GET /classify/test-canary"
C_BODY="$(curl -sS --max-time 10 -o - -w '\nHTTP_CODE:%{http_code}' \
  -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" \
  "${SIDECAR}/classify/test-canary" || true)"
C_CODE="$(printf '%s\n' "${C_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
C_JSON="$(printf '%s\n' "${C_BODY}" | sed '/^HTTP_CODE:/d')"
echo "FACT canary http=${C_CODE} $(json_excerpt "${C_JSON}")"
if [[ "${C_CODE}" != "200" ]]; then
  echo "ERROR: classify canary not 200" >&2
  exit 1
fi

echo "==> A unique block ${BLOCK_DOMAIN}"
B_ADD_BODY="$(curl -sS --max-time 15 -o - -w '\nHTTP_CODE:%{http_code}' -X POST "${SIDECAR}/admin/blocklist/add" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  -H "Content-Type: application/json" \
  -d "{\"domain\":\"${BLOCK_DOMAIN}\"}" || true)"
B_ADD_CODE="$(printf '%s\n' "${B_ADD_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
echo "FACT blocklist_add http=${B_ADD_CODE} $(json_excerpt "$(printf '%s\n' "${B_ADD_BODY}" | sed '/^HTTP_CODE:/d')")"
curl -sS --max-time 20 -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
  -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" || true
echo
REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
MEM=""
for _ in $(seq 1 15); do
  MEM="$(REDIS_PASS="${REDIS_PASS:-}" amastan_docker_redis_cli swg-project-redis-master-1 \
    SISMEMBER tenant:global:swg:blocklist "${BLOCK_DOMAIN}" 2>/dev/null | tail -1 | tr -d '\r' || true)"
  [[ "${MEM}" == "1" ]] && break
  sleep 1
done
sleep 2
B1_BODY="$(mktemp)"
B1_CODE="$(curl -sS -o "${B1_BODY}" -w '%{http_code}' --connect-timeout 5 --max-time 15 \
  -x "${PROXY}" -H "Host: ${BLOCK_DOMAIN}" "http://${BLOCK_DOMAIN}/" || echo 000)"
B1_SNIP="$(head -c 160 "${B1_BODY}" 2>/dev/null | tr '\n' ' ')"
rm -f "${B1_BODY}"
echo "FACT qa_block_proxy http=${B1_CODE} redis_sismember=${MEM:-?} snip=${B1_SNIP}"

echo "==> A DELETE ${BLOCK_DOMAIN} + rebuild"
cleanup_block
BL_BODY="$(curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
  "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=${BLOCK_DOMAIN}" || true)"
echo "FACT leftover_query $(printf '%s' "${BL_BODY}" | tr '\n' ' ' | cut -c1-300)"
MEM2="$(REDIS_PASS="${REDIS_PASS:-}" amastan_docker_redis_cli swg-project-redis-master-1 \
  SISMEMBER tenant:global:swg:blocklist "${BLOCK_DOMAIN}" 2>/dev/null | tail -1 | tr -d '\r' || true)"
echo "FACT leftover_redis_sismember=${MEM2}"
if [[ "${MEM2}" != "1" ]]; then
  echo "FACT leftover_policy=none domain=${BLOCK_DOMAIN}"
else
  echo "FACT leftover_policy=redis domain=${BLOCK_DOMAIN}"
fi

echo "==> D phishing classify control"
PHISH="http://paypal.com.security-verify.xyz/login?session=expired"
M2_BODY="$(curl -sS --max-time 30 -o - -w '\nHTTP_CODE:%{http_code}' -X POST "${SIDECAR}/classify" \
  -H @"$(amastan_bearer_hdr "${CLASSIFY_JWT}")" \
  -H "Content-Type: application/json" \
  -d "{\"url\":\"${PHISH}\",\"method\":\"GET\",\"jwt_token\":\"${CLASSIFY_JWT}\",\"channel\":\"web\"}" || true)"
M2_CODE="$(printf '%s\n' "${M2_BODY}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
M2_JSON="$(printf '%s\n' "${M2_BODY}" | sed '/^HTTP_CODE:/d')"
echo "FACT phishing http=${M2_CODE} $(json_excerpt "${M2_JSON}") SWG_ML_DISABLED=${ML_DISABLED} FAIL_OPEN=${FAIL_OPEN_ENV}"

echo "==> D Triton ready"
M1_RC=0
"${ROOT}/scripts/appliance/probe-triton-ready.sh" >"${OUT_DIR}/triton-ready.txt" 2>&1 || M1_RC=$?
grep '^PROBE' "${OUT_DIR}/triton-ready.txt" || true
echo "FACT triton_probe_rc=${M1_RC}"

echo "==> B classify ALL n=${N_URLS} concurrency<=10"
CLS_RC=0
python3 "${BULK_PY}" \
  --mode classify \
  --urls "${URLS_FILE}" \
  --out "${OUT_DIR}/classify.tsv" \
  --sidecar "${SIDECAR}" \
  --jwt "${CLASSIFY_JWT}" \
  --concurrency 10 \
  --timeout 20 \
  --health-every 40 \
  --containers "swg-project-haproxy-1,swg-project-envoy-a-1,swg-project-envoy-b-1,swg-project-sidecar-a-1,swg-project-triton-1" \
  || CLS_RC=$?
echo "FACT classify_bulk_rc=${CLS_RC}"

echo "==> C proxy ALL n=${N_URLS} concurrency<=8"
PX_RC=0
if [[ "${CLS_RC}" -eq 2 ]]; then
  echo "SKIP proxy: classify aborted on unhealthy stack"
  PX_RC=2
  printf 'host\thttp\tkind\tms\tnote\n' >"${OUT_DIR}/proxy.tsv"
else
  python3 "${BULK_PY}" \
    --mode proxy \
    --urls "${URLS_FILE}" \
    --out "${OUT_DIR}/proxy.tsv" \
    --proxy "${PROXY}" \
    --sidecar "${SIDECAR}" \
    --concurrency 8 \
    --timeout 8 \
    --health-every 40 \
    --containers "swg-project-haproxy-1,swg-project-envoy-a-1,swg-project-envoy-b-1,swg-project-sidecar-a-1,swg-project-triton-1" \
    || PX_RC=$?
fi
echo "FACT proxy_bulk_rc=${PX_RC}"

python3 - "${OUT_DIR}" "${N_URLS}" "${CLS_RC}" "${PX_RC}" "${BLOCK_DOMAIN}" "${B1_CODE}" "${MEM2:-}" "${ML_DISABLED}" "${FAIL_OPEN_ENV}" <<'PY'
import json, sys
from collections import Counter
from pathlib import Path
out = Path(sys.argv[1])
n_urls = int(sys.argv[2])
cls_rc = int(sys.argv[3])
px_rc = int(sys.argv[4])
block_domain = sys.argv[5]
b1_code = sys.argv[6]
leftover_mem = sys.argv[7]
ml = sys.argv[8]
fail_open = sys.argv[9]

def load_tsv(p):
    if not p.exists():
        return [], []
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return [], []
    hdr = lines[0].split("\t")
    rows = []
    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split("\t")
        rows.append(dict(zip(hdr, parts + [""] * (len(hdr) - len(parts)))))
    return hdr, rows

_, cls = load_tsv(out / "classify.tsv")
_, px = load_tsv(out / "proxy.tsv")
cv = Counter((r.get("verdict") or "error").lower() for r in cls)
pk = Counter((r.get("kind") or "skip") for r in px)
cls_http_err = sum(1 for r in cls if (r.get("http") or "000") not in {"200", ""})
summary = {
    "n_urls": n_urls,
    "classify_attempted": len(cls),
    "classify_allow": cv.get("allow", 0),
    "classify_block": cv.get("block", 0),
    "classify_rbi": cv.get("rbi", 0),
    "classify_error": cv.get("error", 0) + sum(v for k, v in cv.items() if k not in {"allow", "block", "rbi", "error"}),
    "classify_verdicts": dict(cv),
    "classify_non_200": cls_http_err,
    "classify_rc": cls_rc,
    "proxy_attempted": len(px),
    "proxy_swg_403": pk.get("swg-403", 0),
    "proxy_origin_ok": pk.get("origin-ok", 0),
    "proxy_origin_other": pk.get("origin-other", 0),
    "proxy_skip": pk.get("skip", 0),
    "proxy_kinds": dict(pk),
    "proxy_rc": px_rc,
    "qa_block_domain": block_domain,
    "qa_block_http": b1_code,
    "leftover_redis": leftover_mem,
    "leftover_policy": "none" if leftover_mem != "1" else "redis",
    "SWG_ML_DISABLED": ml,
    "FAIL_OPEN": fail_open,
    "classify_block_hosts": [r.get("host") for r in cls if (r.get("verdict") or "").lower() == "block"][:30],
    "classify_rbi_hosts": [r.get("host") for r in cls if (r.get("verdict") or "").lower() == "rbi"][:30],
    "classify_error_hosts": [r.get("host") for r in cls if (r.get("verdict") or "").lower() not in {"allow", "block", "rbi"}][:30],
    "proxy_swg_403_hosts": [r.get("host") for r in px if r.get("kind") == "swg-403"][:30],
}
(out / "counts.json").write_text(json.dumps(summary, indent=2) + "\n")
print("FACT counts " + json.dumps(summary, separators=(",", ":")))
PY

echo "OUT_DIR=${OUT_DIR}"
echo "==> benign-bed complete classify_rc=${CLS_RC} proxy_rc=${PX_RC}"
if [[ "${CLS_RC}" -eq 2 || "${PX_RC}" -eq 2 ]]; then
  exit 2
fi
exit 0

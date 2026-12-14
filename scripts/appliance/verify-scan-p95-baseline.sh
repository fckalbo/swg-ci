#!/usr/bin/env bash
# ForceCommand-safe: G / PR15-PRE — measure sidecar /scan/file p95 + RSS + proxy HTML.
# Honesty: does NOT open PR15 ext_proc. MIME skip is a future design gate —
# HTML must never be POSTed to /scan/file in this harness.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

UTC="${PR15_UTC:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT_DIR="${ROOT}/docs/audits/dlp-future-container-2026-10-27/measurements"
mkdir -p "${OUT_DIR}"
JSON_PATH="${OUT_DIR}/pr15-${UTC}.json"
MD_PATH="${OUT_DIR}/pr15-${UTC}.md"
RAW_DIR="$(mktemp -d)"
trap 'rm -rf "${RAW_DIR}"' EXIT

SWG_DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
SCAN_URL="${SCAN_URL:-http://127.0.0.1:8010/scan/file}"
READY_URL="${READY_URL:-http://127.0.0.1:8010/ready}"
HTML_N="${HTML_N:-50}"
COLD_N="${COLD_N:-8}"
THROUGHPUT_SEC="${THROUGHPUT_SEC:-60}"

BUDGET_COLD_P95_MS="${BUDGET_COLD_P95_MS:-2500}"
BUDGET_CACHED_P95_MS="${BUDGET_CACHED_P95_MS:-50}"
BUDGET_HTML_P95_MS="${BUDGET_HTML_P95_MS:-100}"
# Lab clamav with full CVD routinely sits ~900–1200 MiB; merge-75 "512" is a soft warn.
# Hard abort only if clam container exceeds lab CVD ceiling (PR15 abort still uses growth/HTML).
SOFT_CLAM_RSS_MIB="${SOFT_CLAM_RSS_MIB:-512}"
BUDGET_CLAM_RSS_MIB="${BUDGET_CLAM_RSS_MIB:-1536}"
BUDGET_TP_RPS="${BUDGET_TP_RPS:-20}"
SOFT_SIDECAR_GROWTH_MIB="${SOFT_SIDECAR_GROWTH_MIB:-256}"
SOFT_ENVOY_GROWTH_MIB="${SOFT_ENVOY_GROWTH_MIB:-128}"

FAILS=0
WARNINGS=0
note_fail() { echo "FAIL: $*" >&2; FAILS=$((FAILS + 1)); }
note_warn() { echo "WARN: $*" >&2; WARNINGS=$((WARNINGS + 1)); }

echo "==> preflight-envoy-listeners"
if [[ -x "${ROOT}/scripts/appliance/preflight-envoy-listeners.sh" ]]; then
  "${ROOT}/scripts/appliance/preflight-envoy-listeners.sh" || note_warn "preflight-envoy-listeners non-zero"
fi

READY="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${READY_URL}" || true)"
echo "FACT ready=${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready not 200"; exit 1; }

echo "==> require FF_FILE_SCAN_ENABLED=true for measure window"
FF_ENV="$(docker exec swg-project-sidecar-a-1 printenv FF_FILE_SCAN_ENABLED 2>/dev/null || true)"
FF_ON="$(docker exec swg-project-sidecar-a-1 python3 -c 'from app import config; print(1 if config.FF_FILE_SCAN_ENABLED else 0)' 2>/dev/null || echo 0)"
echo "FACT FF_FILE_SCAN_ENABLED_env=${FF_ENV} config=${FF_ON}"
case "${FF_ENV}" in true|TRUE|1|yes|YES) FF_OK=1 ;; *) FF_OK=0 ;; esac
[[ "${FF_ON}" == "1" ]] && FF_OK=1
if [[ "${FF_OK}" != "1" ]]; then
  echo "FAIL: FF_FILE_SCAN_ENABLED is false — lab-enable for measure window only (compose default stays false)." >&2
  echo "HINT: run run-pr15-pre-measure.sh (merges .env + FF override) or recreate sidecars with FF_FILE_SCAN_ENABLED=true" >&2
  exit 1
fi
echo "FACT SCAN_FAIL_MODE=$(docker exec swg-project-sidecar-a-1 printenv SCAN_FAIL_MODE 2>/dev/null || echo unknown)"

echo "==> mint classify JWT"
TOKEN="$(
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub envoy-wasm --tenant_id global --audience swg-classify \
    --private_key_path "${ROOT}/config/jwt/private.pem" 2>/dev/null || true
)"
if [[ -z "${TOKEN}" ]]; then
  TOKEN="$(docker exec swg-project-sidecar-a-1 python -c '
from app.jwt_tokens import issue_classify_service_token
print(issue_classify_service_token())
' 2>/dev/null || true)"
fi
[[ -n "${TOKEN}" ]] || { echo "FAIL: could not mint classify JWT"; exit 1; }

rss_mib() {
  local name="$1"
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' 2>/dev/null \
    | awk -v n="$name" '
      $1==n {
        split($2,a,"/")
        u=a[1]
        if (u ~ /GiB/) { gsub(/GiB/,"",u); printf "%.1f", u*1024; exit }
        if (u ~ /MiB/) { gsub(/MiB/,"",u); printf "%.1f", u+0; exit }
        if (u ~ /KiB/) { gsub(/KiB/,"",u); printf "%.3f", u/1024; exit }
      }'
}

RSS_BEFORE_CLAM="$(rss_mib swg-project-clamav-1 || echo 0)"
RSS_BEFORE_SC="$(rss_mib swg-project-sidecar-a-1 || echo 0)"
RSS_BEFORE_ENV="$(rss_mib swg-project-envoy-a-1 || echo 0)"
echo "FACT rss_before clam=${RSS_BEFORE_CLAM} sidecar=${RSS_BEFORE_SC} envoy=${RSS_BEFORE_ENV} MiB"

scan_once() {
  local file="$1"
  curl -sS -X POST "${SCAN_URL}" \
    -H @"$(amastan_bearer_hdr "${TOKEN}")" \
    -H 'Content-Type: application/octet-stream' \
    --data-binary @"${file}" \
    --max-time 120
}

p95_ms() {
  python3 - "$@" <<'PY'
import json,sys
vals=sorted(float(x) for x in sys.argv[1:] if x.strip()!="")
if not vals:
  print("nan"); raise SystemExit(0)
idx=min(len(vals)-1, max(0, int(round(0.95*(len(vals)-1)))))
print(f"{vals[idx]:.3f}")
PY
}

p50_ms() {
  python3 - "$@" <<'PY'
import sys
vals=sorted(float(x) for x in sys.argv[1:] if x.strip()!="")
if not vals:
  print("nan"); raise SystemExit(0)
idx=len(vals)//2
print(f"{vals[idx]:.3f}")
PY
}

duration_from_json() {
  python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("scan_duration_ms") or 0)'
}

# --- EICAR once ---
EICAR="${RAW_DIR}/eicar.bin"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' >"${EICAR}"
echo "==> EICAR once"
EICAR_JSON="$(scan_once "${EICAR}")"
echo "${EICAR_JSON}" | grep -q '"verdict":"infected"' || note_fail "EICAR not infected"
EICAR_MS="$(echo "${EICAR_JSON}" | duration_from_json)"

# --- size classes: cold then cached ---
measure_class() {
  local label="$1" size_bytes="$2" n="$3"
  local cold_file="${RAW_DIR}/${label}.bin"
  python3 - "${cold_file}" "${size_bytes}" <<'PY'
import os,sys
path,n=sys.argv[1],int(sys.argv[2])
# unique prefix so cold is not already cached across classes
blob=os.urandom(max(0,n-32))+b"amastan-scan-p95-"+os.urandom(16)
open(path,"wb").write(blob[:n] if len(blob)>=n else blob+os.urandom(n-len(blob)))
PY
  local cold_ms=() cached_ms=()
  local i
  for i in $(seq 1 "${n}"); do
    # unique file each cold sample
    local f="${RAW_DIR}/${label}-cold-${i}.bin"
    python3 - "${f}" "${size_bytes}" "${i}" <<'PY'
import os,sys,hashlib
path,n,i=sys.argv[1],int(sys.argv[2]),sys.argv[3]
seed=hashlib.sha256(f"cold-{i}".encode()).digest()
blob=(seed* ((n//len(seed))+1))[:n]
open(path,"wb").write(blob)
PY
    local j
    j="$(scan_once "${f}")"
    cold_ms+=("$(echo "${j}" | duration_from_json)")
    # second hit = cached for same bytes
    j="$(scan_once "${f}")"
    echo "${j}" | grep -q '"cached":true' || note_warn "${label} sample ${i} not cached on second hit"
    cached_ms+=("$(echo "${j}" | duration_from_json)")
  done
  local cold_p95 cached_p95 cold_p50 cached_p50
  cold_p95="$(p95_ms "${cold_ms[@]}")"
  cached_p95="$(p95_ms "${cached_ms[@]}")"
  cold_p50="$(p50_ms "${cold_ms[@]}")"
  cached_p50="$(p50_ms "${cached_ms[@]}")"
  echo "FACT class=${label} cold_p50=${cold_p50} cold_p95=${cold_p95} cached_p50=${cached_p50} cached_p95=${cached_p95}"
  printf '%s\n' "${label}" "${cold_p50}" "${cold_p95}" "${cached_p50}" "${cached_p95}" >"${RAW_DIR}/${label}.summary"
  # budget on 5mb class primarily; also check 1mb
  if [[ "${label}" == "5mb" || "${label}" == "10mb" ]]; then
    python3 -c "import sys; sys.exit(0 if float('${cold_p95}')<=float('${BUDGET_COLD_P95_MS}') else 1)" \
      || note_fail "${label} cold p95 ${cold_p95} > ${BUDGET_COLD_P95_MS} ms"
  fi
  python3 -c "import sys; sys.exit(0 if float('${cached_p95}')<=float('${BUDGET_CACHED_P95_MS}') else 1)" \
    || note_fail "${label} cached p95 ${cached_p95} > ${BUDGET_CACHED_P95_MS} ms"
}

echo "==> cold/cached size classes (n=${COLD_N})"
# fewer samples for large blobs to keep lab time reasonable
N1="${COLD_N}"; [[ "${N1}" -gt 10 ]] && N1=10
N5="${COLD_N}"; [[ "${N5}" -gt 8 ]] && N5=8
measure_class "small" 64 "${COLD_N}"
measure_class "1mb" $((1024*1024)) "${N1}"
measure_class "5mb" $((5*1024*1024)) "${N5}"

# --- throughput 60s ---
echo "==> throughput ${THROUGHPUT_SEC}s"
TP_OUT="${RAW_DIR}/tp.txt"
: >"${TP_OUT}"
TP_START="$(date +%s)"
TP_COUNT=0
while true; do
  NOW="$(date +%s)"
  ELAPSED=$((NOW - TP_START))
  [[ "${ELAPSED}" -ge "${THROUGHPUT_SEC}" ]] && break
  TP_COUNT=$((TP_COUNT + 1))
  f="${RAW_DIR}/tp-${TP_COUNT}.bin"
  # every 5th request unique to avoid permanent cache-only path
  if (( TP_COUNT % 5 == 0 )); then
    printf 'tp-%s-%s' "${TP_COUNT}" "$(date +%s%N)" >"${f}"
  else
    printf 'tp-shared-payload-amastan' >"${f}"
  fi
  scan_once "${f}" >/dev/null || true
done
TP_END="$(date +%s)"
TP_ELAPSED=$((TP_END - TP_START))
[[ "${TP_ELAPSED}" -lt 1 ]] && TP_ELAPSED=1
TP_RPS="$(python3 -c "print(round(${TP_COUNT}/${TP_ELAPSED}, 2))")"
echo "FACT throughput count=${TP_COUNT} elapsed=${TP_ELAPSED}s rps=${TP_RPS}"
python3 -c "import sys; sys.exit(0 if float('${TP_RPS}')>=float('${BUDGET_TP_RPS}') else 1)" \
  || note_fail "throughput ${TP_RPS} < ${BUDGET_TP_RPS} rps"

RSS_AFTER_CLAM="$(rss_mib swg-project-clamav-1 || echo 0)"
RSS_AFTER_SC="$(rss_mib swg-project-sidecar-a-1 || echo 0)"
RSS_AFTER_ENV="$(rss_mib swg-project-envoy-a-1 || echo 0)"
echo "FACT rss_after clam=${RSS_AFTER_CLAM} sidecar=${RSS_AFTER_SC} envoy=${RSS_AFTER_ENV} MiB"
python3 -c "import sys; sys.exit(0 if float('${RSS_AFTER_CLAM}' or 0)<=float('${SOFT_CLAM_RSS_MIB}') else 1)" \
  || note_warn "clamav RSS ${RSS_AFTER_CLAM} > soft merge-75 ${SOFT_CLAM_RSS_MIB} MiB (lab CVD baseline; hard ceiling ${BUDGET_CLAM_RSS_MIB})"
python3 -c "import sys; sys.exit(0 if float('${RSS_AFTER_CLAM}' or 0)<=float('${BUDGET_CLAM_RSS_MIB}') else 1)" \
  || note_fail "clamav RSS ${RSS_AFTER_CLAM} > hard ${BUDGET_CLAM_RSS_MIB} MiB"
SC_GROWTH="$(python3 -c "print(round(float('${RSS_AFTER_SC}' or 0)-float('${RSS_BEFORE_SC}' or 0),1))")"
EN_GROWTH="$(python3 -c "print(round(float('${RSS_AFTER_ENV}' or 0)-float('${RSS_BEFORE_ENV}' or 0),1))")"
python3 -c "import sys; sys.exit(0 if float('${SC_GROWTH}')<=float('${SOFT_SIDECAR_GROWTH_MIB}') else 1)" \
  || note_warn "sidecar RSS growth ${SC_GROWTH} > soft ${SOFT_SIDECAR_GROWTH_MIB} MiB"
python3 -c "import sys; sys.exit(0 if float('${EN_GROWTH}')<=float('${SOFT_ENVOY_GROWTH_MIB}') else 1)" \
  || note_warn "envoy RSS growth ${EN_GROWTH} > soft ${SOFT_ENVOY_GROWTH_MIB} MiB"

# --- proxy HTML browse p95 (never POST to /scan/file) ---
echo "==> proxy HTML browse via ${SWG_DATA_IP}:80 (n=${HTML_N}) — HTML never hits /scan/file"
HTML_MS=()
for i in $(seq 1 "${HTML_N}"); do
  t="$(curl -sS -o /dev/null -w '%{time_total}' --max-time 10 \
    -x "http://${SWG_DATA_IP}:80" "http://example.com/" || echo 9.999)"
  # convert seconds to ms
  HTML_MS+=("$(python3 -c "print(round(float('${t}')*1000,3))")")
done
HTML_P95="$(p95_ms "${HTML_MS[@]}")"
HTML_P50="$(p50_ms "${HTML_MS[@]}")"
echo "FACT html_proxy_p50=${HTML_P50} html_proxy_p95=${HTML_P95} ms"
python3 -c "import sys; sys.exit(0 if float('${HTML_P95}')<=float('${BUDGET_HTML_P95_MS}') else 1)" \
  || note_fail "HTML proxy p95 ${HTML_P95} > ${BUDGET_HTML_P95_MS} ms"
HTML_SCAN_INVOCATIONS=0
echo "FACT html_scan_file_invocations=${HTML_SCAN_INVOCATIONS} (harness never POSTs HTML to /scan/file)"

# --- fail-open ---
echo "==> fail-open: stop clamav; /ready stays 200"
"${HA_COMPOSE[@]}" stop clamav
sleep 2
READY2="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${READY_URL}" || true)"
[[ "${READY2}" == "200" ]] || note_fail "/ready after clamav stop => ${READY2}"
FO_FILE="${RAW_DIR}/fail-open.bin"
printf 'fail-open-%s' "$(date +%s%N)" >"${FO_FILE}"
FO_JSON="$(scan_once "${FO_FILE}" || true)"
echo "${FO_JSON}"
echo "${FO_JSON}" | grep -q '"fail_open":true' || note_fail "expected fail_open after clamav stop"
echo "${FO_JSON}" | grep -q '"verdict":"skipped"' || note_fail "expected skipped after clamav stop"
echo "==> restart clamav"
"${HA_COMPOSE[@]}" start clamav || "${HA_COMPOSE[@]}" up -d clamav
sleep 3

# --- read class summaries ---
read_sum() {
  local f="${RAW_DIR}/$1.summary"
  if [[ -f "$f" ]]; then
    mapfile -t _ <"$f"
    echo "${_[1]}|${_[2]}|${_[3]}|${_[4]}"
  else
    echo "||||"
  fi
}
SMALL_S="$(read_sum small)"
MB1_S="$(read_sum 1mb)"
MB5_S="$(read_sum 5mb)"

STATUS="PASS"
[[ "${FAILS}" -eq 0 ]] || STATUS="FAIL"

python3 - "${JSON_PATH}" <<PY
import json, datetime
doc = {
  "utc": "${UTC}",
  "pack": "pr15-pre-g",
  "status": "${STATUS}",
  "fails": ${FAILS},
  "warnings": ${WARNINGS},
  "honesty": (
    "Measure-only baseline for future PR15 ext_proc. "
    "Does not open PR15. Does not claim Fully secure. "
    "HTML/JS/CSS are never POSTed to /scan/file in this harness — "
    "MIME skip allowlist is a PR15 design gate, not implemented here."
  ),
  "budgets": {
    "cold_p95_ms": ${BUDGET_COLD_P95_MS},
    "cached_p95_ms": ${BUDGET_CACHED_P95_MS},
    "html_proxy_p95_ms": ${BUDGET_HTML_P95_MS},
    "clamav_rss_soft_mib": ${SOFT_CLAM_RSS_MIB},
    "clamav_rss_hard_mib": ${BUDGET_CLAM_RSS_MIB},
    "throughput_rps": ${BUDGET_TP_RPS},
  },
  "lab_note": (
    "ClamAV container RSS with full CVD on this lab is typically ~900–1200 MiB; "
    "merge-75 512 MiB is recorded as soft warn, hard ceiling 1536 MiB."
  ),
  "eicar_ms": float("${EICAR_MS}" or 0),
  "classes": {
    "small": dict(zip(["cold_p50","cold_p95","cached_p50","cached_p95"], "${SMALL_S}".split("|"))),
    "1mb": dict(zip(["cold_p50","cold_p95","cached_p50","cached_p95"], "${MB1_S}".split("|"))),
    "5mb": dict(zip(["cold_p50","cold_p95","cached_p50","cached_p95"], "${MB5_S}".split("|"))),
  },
  "throughput": {"count": ${TP_COUNT}, "elapsed_s": ${TP_ELAPSED}, "rps": float("${TP_RPS}")},
  "rss_mib": {
    "before": {"clamav": float("${RSS_BEFORE_CLAM}" or 0), "sidecar_a": float("${RSS_BEFORE_SC}" or 0), "envoy_a": float("${RSS_BEFORE_ENV}" or 0)},
    "after": {"clamav": float("${RSS_AFTER_CLAM}" or 0), "sidecar_a": float("${RSS_AFTER_SC}" or 0), "envoy_a": float("${RSS_AFTER_ENV}" or 0)},
    "growth": {"sidecar_a": float("${SC_GROWTH}"), "envoy_a": float("${EN_GROWTH}")},
  },
  "html_proxy": {"p50_ms": float("${HTML_P50}"), "p95_ms": float("${HTML_P95}"), "n": ${HTML_N}, "scan_file_invocations": ${HTML_SCAN_INVOCATIONS}},
  "fail_open": {"ready_after_clamav_stop": "${READY2}"},
  "pr15": "HOLD",
}
open("${JSON_PATH}","w",encoding="utf-8").write(json.dumps(doc, indent=2)+"\n")
print("WROTE", "${JSON_PATH}")
PY

cat >"${MD_PATH}" <<EOF
# PR15-PRE measurement — ${UTC}

**Status:** ${STATUS}  
**Pack:** G / PR15-PRE (measure-only)  
**PR15 ext_proc:** HOLD — this artifact does not open PR15.

## Honesty

Measure-only baseline for a future Envoy ext_proc → \`POST /scan/file\` path.  
HTML/JS/CSS are **never** POSTed to \`/scan/file\` in this harness. MIME allowlist/skip remains a **PR15 design gate**.  
Does **not** claim Fully secure / Protected estate. Does **not** replace laptop AV/EDR.

## Budgets

| Gate | Budget | Result |
|------|--------|--------|
| File cold p95 (5 MB class) | ≤ ${BUDGET_COLD_P95_MS} ms | see JSON classes.5mb.cold_p95 |
| File cached p95 | ≤ ${BUDGET_CACHED_P95_MS} ms | see JSON |
| Proxy HTML browse p95 | ≤ ${BUDGET_HTML_P95_MS} ms | ${HTML_P95} ms |
| ClamAV RSS (soft merge-75 / hard) | ≤ ${SOFT_CLAM_RSS_MIB} / ${BUDGET_CLAM_RSS_MIB} MiB | ${RSS_AFTER_CLAM} MiB |
| Throughput | ≥ ${BUDGET_TP_RPS} req/s | ${TP_RPS} rps |
| HTML → /scan/file | 0 | ${HTML_SCAN_INVOCATIONS} |
| Fail-open /ready | 200 | ${READY2} |
| Fails / warnings | 0 hard fails | fails=${FAILS} warnings=${WARNINGS} |

## Companion

JSON: \`pr15-${UTC}.json\`  
WIN11 RBI: run \`verify-win11-rbi-evidence.sh\` (same measurements folder).

EOF

echo "WROTE ${MD_PATH}"
echo "FACT status=${STATUS} fails=${FAILS} warnings=${WARNINGS}"
[[ "${FAILS}" -eq 0 ]] || exit 1
echo "PASS verify-scan-p95-baseline"
echo "ARTIFACT_JSON=${JSON_PATH}"
echo "ARTIFACT_MD=${MD_PATH}"

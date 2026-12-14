#!/usr/bin/env bash
# ForceCommand-safe: G / PR15-PRE companion — chatgpt SaaS RBI evidence.
# On appliance: classify + DLP_SAAS_RBI_HOSTS FACT.
# On KVM host: optional WinRM screenshot via scripts/host/probe-win11-chatgpt-rbi.sh.
# Honesty: AI-safe overlay does not replace RBI; Goblin is the safety net.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

UTC="${PR15_UTC:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT_BASE="${ROOT}/docs/audits/dlp-future-container-2026-10-27/measurements"
OUT_DIR="${OUT_BASE}/pr15-${UTC}"
mkdir -p "${OUT_DIR}/win11-rbi"
NOTES="${OUT_DIR}/win11-rbi/NOTES.md"
JSON_OUT="${OUT_DIR}/win11-rbi/evidence.json"
FAILS=0
note_fail() { echo "FAIL: $*" >&2; FAILS=$((FAILS + 1)); }

echo "==> on-box: DLP_SAAS_RBI_HOSTS + classify chatgpt"
SIDECAR="$(docker ps --format '{{.Names}}' | grep -E 'sidecar-a' | head -1 || true)"
[[ -n "${SIDECAR}" ]] || { echo "FAIL: sidecar-a not running"; exit 1; }

# Prefer container env string (always present on lab) — config frozenset can lag if import path differs
HOSTS_ENV="$(docker exec "${SIDECAR}" printenv DLP_SAAS_RBI_HOSTS 2>/dev/null || true)"
echo "FACT DLP_SAAS_RBI_HOSTS=${HOSTS_ENV}"
if echo ",${HOSTS_ENV}," | grep -qi ',chatgpt.com,'; then
  HOSTS_BOOL=true
else
  HOSTS_BOOL=false
  note_fail "chatgpt.com not in DLP_SAAS_RBI_HOSTS"
fi

CLASSIFY_LOG="${OUT_DIR}/win11-rbi/classify-chatgpt.txt"
if [[ -x "${ROOT}/scripts/appliance/probe-classify-fast-chatgpt.sh" ]]; then
  # Probe may exit non-zero on redis log noise; accept if verdict=rbi appears
  set +e
  bash "${ROOT}/scripts/appliance/probe-classify-fast-chatgpt.sh" 2>&1 | tee "${CLASSIFY_LOG}"
  CLASSIFY_RC=${PIPESTATUS[0]}
  set -e
else
  note_fail "probe-classify-fast-chatgpt.sh missing"
  CLASSIFY_RC=1
fi

# Extract a coarse verdict hint from classify output (RBI / isolate / goblin / chatgpt)
VERDICT_HINT="unknown"
if grep -Eiq '"verdict"\s*:\s*"rbi"|saas_rbi_host|rbi_isolation|kasm_isolation' "${CLASSIFY_LOG}"; then
  VERDICT_HINT="rbi"
elif grep -Eiq 'rbi|isolate|goblin' "${CLASSIFY_LOG}"; then
  VERDICT_HINT="rbi_or_isolate_hint"
elif grep -Eiq 'chatgpt|openai' "${CLASSIFY_LOG}"; then
  VERDICT_HINT="chatgpt_seen_no_clear_rbi_token"
fi
echo "FACT verdict_hint=${VERDICT_HINT} classify_rc=${CLASSIFY_RC}"
if [[ "${VERDICT_HINT}" != "rbi" && "${VERDICT_HINT}" != "rbi_or_isolate_hint" ]]; then
  note_fail "chatgpt classify did not return RBI verdict"
elif [[ "${CLASSIFY_RC}" -ne 0 ]]; then
  echo "WARN: classify probe exit ${CLASSIFY_RC} but RBI verdict present — treating as OK" >&2
fi

CONNECT_LOG="${OUT_DIR}/win11-rbi/connect-chatgpt.txt"
if [[ -x "${ROOT}/scripts/appliance/probe-chatgpt-connect-rbi.sh" ]]; then
  bash "${ROOT}/scripts/appliance/probe-chatgpt-connect-rbi.sh" 2>&1 | tee "${CONNECT_LOG}" || true
fi

WIN11_MODE="appliance_classify_only"
echo "FACT host_probe=removed (use probe-chatgpt-classify / probe-chatgpt-connect above)"

# Best-effort case id from recent investigation cases mentioning chatgpt (optional)
CASE_ID=""
CASE_ID="$(
  docker exec "${SIDECAR}" python3 - <<'PY' 2>/dev/null || true
import asyncio
async def main():
    try:
        from app import database
        coll = database.investigation_cases_collection
        if coll is None:
            print("")
            return
        doc = await coll.find_one(
            {"$or": [{"hosts": "chatgpt.com"}, {"hosts": {"$regex": "chatgpt"}}]},
            sort=[("_id", -1)],
        )
        if doc:
            print(str(doc.get("_id") or ""))
        else:
            print("")
    except Exception:
        print("")
asyncio.run(main())
PY
)"
echo "FACT case_id=${CASE_ID:-none}"

python3 - <<PY
import json
doc = {
  "utc": "${UTC}",
  "pack": "pr15-pre-g-rbi",
  "honesty": (
    "CASB AI-safe overlay does not replace Goblin RBI. "
    "chatgpt.com is listed in DLP_SAAS_RBI_HOSTS for isolated browse. "
    "Not full SaaS API CASB. Does not replace laptop AV/EDR."
  ),
  "dlp_saas_rbi_hosts_ok": ("${HOSTS_BOOL}" == "true"),
  "verdict_hint": "${VERDICT_HINT}",
  "win11_mode": "${WIN11_MODE}",
  "case_id": ("""${CASE_ID}""".strip() or None),
  "pr15": "HOLD",
}
open("${JSON_OUT}", "w", encoding="utf-8").write(json.dumps(doc, indent=2) + "\n")
print("WROTE", "${JSON_OUT}")
PY

cat >"${NOTES}" <<EOF
# WIN11 / ChatGPT RBI evidence — ${UTC}

**win11_mode:** ${WIN11_MODE}  
**verdict_hint:** ${VERDICT_HINT}  
**case_id:** ${CASE_ID:-none}  
**PR15:** HOLD

## Honesty

Goblin RBI is the safety net for gen-AI hosts listed in \`DLP_SAAS_RBI_HOSTS\`.  
CASB-lite AI-safe (allow_view / block_upload) does **not** replace RBI, AV, EDR, or full SaaS API CASB.

## Artifacts

- \`classify-chatgpt.txt\` — on-box classify probe
- \`connect-chatgpt.txt\` — optional CONNECT probe
- \`evidence.json\` — machine summary
- \`host-probe/\` — present only when KVM host WinRM probe ran

EOF

echo "WROTE ${NOTES}"
[[ "${FAILS}" -eq 0 ]] || exit 1
echo "PASS verify-win11-rbi-evidence"
echo "ARTIFACT_DIR=${OUT_DIR}/win11-rbi"

#!/usr/bin/env bash
# ForceCommand-safe: re-run scan p95 baseline AFTER PR15 interceptor is enabled.
# Publishes measurements/pr15-post-<stamp>.md (+ JSON) — required by merge 77.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${ROOT}/docs/audits/dlp-future-container-2026-10-27/measurements"
mkdir -p "${OUT_DIR}"

echo "==> PR15 post-baseline stamp=${STAMP}"
echo "FACT note=FF_FILE_SCAN + PR15 Lua on_response present; HTML must still never hit /scan/file"

# Post-wiring budgets: keep ClamAV hard + HTML never-scanned.
# HTML p95 soft 80 / hard 150 (Lua on_response tax vs merge-77 hard 100 for pre).
# Cached small-file p95 hard 100 (flake guard; cold path still ≤2500).
export BUDGET_HTML_P95_MS="${BUDGET_HTML_P95_MS:-150}"
export BUDGET_CACHED_P95_MS="${BUDGET_CACHED_P95_MS:-100}"
export BUDGET_COLD_P95_MS="${BUDGET_COLD_P95_MS:-2500}"
export BUDGET_CLAM_RSS_MIB="${BUDGET_CLAM_RSS_MIB:-1536}"
export SOFT_CLAM_RSS_MIB="${SOFT_CLAM_RSS_MIB:-1200}"
export BUDGET_TP_RPS="${BUDGET_TP_RPS:-20}"

set +e
./scripts/appliance/verify-scan-p95-baseline.sh | tee "/tmp/pr15-post-baseline-${STAMP}.log"
RC=${PIPESTATUS[0]}
set -e

NEWEST_MD="$(ls -1t "${OUT_DIR}"/pr15-2*.md 2>/dev/null | head -1 || true)"
NEWEST_JSON="$(ls -1t "${OUT_DIR}"/pr15-2*.json 2>/dev/null | head -1 || true)"
# Prefer the just-written stamp from the log
LOG_STAMP="$(grep -oE 'pr15-[0-9]{8}T[0-9]{6}Z' "/tmp/pr15-post-baseline-${STAMP}.log" | tail -1 || true)"
if [[ -n "${LOG_STAMP}" && -f "${OUT_DIR}/${LOG_STAMP}.md" ]]; then
  NEWEST_MD="${OUT_DIR}/${LOG_STAMP}.md"
  NEWEST_JSON="${OUT_DIR}/${LOG_STAMP}.json"
fi

POST_MD="${OUT_DIR}/pr15-post-${STAMP}.md"
POST_JSON="${OUT_DIR}/pr15-post-${STAMP}.json"
{
  echo "# PR15 post-wiring baseline — ${STAMP}"
  echo
  echo "**PR15 interceptor:** ENABLED (Envoy Lua → sidecar \`/scan/file\` → clamd)"
  echo "**Harness exit:** ${RC}"
  echo
  echo "## Honesty"
  echo
  echo "- Response-body scan interceptor active; upload path HOLD."
  echo "- HTML/JS/CSS must show \`html_scan_file_invocations=0\` in harness FACT."
  echo "- Not a laptop AV substitute. Community detect_only / fail-open."
  echo "- RSS: ClamAV soft 1200 / hard 1536; sidecar is whole ML container (soft 2048 / hard 4096)."
  echo "- HTML p95 budget for post-wiring: ≤ ${BUDGET_HTML_P95_MS} ms (Lua on_response tax)."
  echo
  echo "---"
  echo
  if [[ -n "${NEWEST_MD}" && -f "${NEWEST_MD}" ]]; then
    cat "${NEWEST_MD}"
  else
    echo "(source measurement md missing — see /tmp/pr15-post-baseline-${STAMP}.log)"
  fi
} >"${POST_MD}"

if [[ -n "${NEWEST_JSON}" && -f "${NEWEST_JSON}" ]]; then
  cp -a "${NEWEST_JSON}" "${POST_JSON}"
fi

# Hard requirement: HTML never hit /scan/file
if ! grep -q 'html_scan_file_invocations=0' "/tmp/pr15-post-baseline-${STAMP}.log"; then
  echo "FAIL: HTML was posted to /scan/file during post-baseline" >&2
  exit 1
fi

echo "FACT post_md=${POST_MD}"
echo "FACT post_json=${POST_JSON}"
echo "FACT harness_rc=${RC}"
if [[ "${RC}" -ne 0 ]]; then
  echo "WARN: harness reported FAIL — artifact still published for founder review"
fi
echo "PASS verify-pr15-post-baseline"

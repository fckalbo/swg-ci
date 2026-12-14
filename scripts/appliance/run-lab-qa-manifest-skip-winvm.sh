#!/usr/bin/env bash
# ForceCommand-safe wrapper: the lab QA manifest WITHOUT the Windows PC.
#
# run-lab-qa-manifest.sh, when the Windows VM answers a ping, enrols it with a new code
# (verify-winvm-agent.sh) and then enrols it again and REVOKES the device
# (verify-winvm-revoke.sh). Its own switch SKIP_WINVM=1 cannot be given over the appliance SSH
# allow-list (first word must be a script path), so this wrapper sets it, in the same pattern as
# deploy-lab-appliance-ha-dirty.sh.
#
#   ./scripts/appliance/run-lab-qa-manifest-skip-winvm.sh [--no-destructive]
#
#   --no-destructive   also sets TIERB_RUN_DESTRUCTIVE=0. The manifest's default is 1: it then
#                      runs the Tier B drills (HA-04 stream reclaim, HA-06 swaps certs/server.crt
#                      and restores certs/ from a copy, HA-07 stops the extra sentinels for 60 s,
#                      and the DLP failover drill). Without this flag nothing changes there.
#
# What this wrapper adds after the manifest ends (the manifest prints no summary and exits 0
# whatever its rows say):
#   - every check that needs the Windows PC is a SKIP row in results.tsv, by id, never a PASS.
#     The manifest prints no row at all for SWG-ID-03 and SWG-ID-05 when SKIP_WINVM=1; the
#     wrapper adds them, marked as added.
#   - a summary: counts, every FAIL / WARN row, the skipped Windows PC ids.
#   - exit status: the manifest's own if not 0; 1 when a FAIL row exists, when a Windows PC check
#     is reported as anything but SKIP, or when the results cannot be read; otherwise 0. Exit 0
#     here means "no FAIL row, Windows PC checks skipped". It never means all green.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MANIFEST="${ROOT}/scripts/appliance/run-lab-qa-manifest.sh"

destructive_note="manifest default (TIERB_RUN_DESTRUCTIVE=${TIERB_RUN_DESTRUCTIVE:-1})"
for arg in "$@"; do
  case "${arg}" in
    --no-destructive)
      export TIERB_RUN_DESTRUCTIVE=0
      destructive_note="off (--no-destructive)"
      ;;
    *)
      echo "usage: $0 [--no-destructive]" >&2
      exit 2
      ;;
  esac
done

export SKIP_WINVM=1
# Same folder name the manifest would choose; chosen here so the results can be read back.
export OUT_DIR="${OUT_DIR:-${ROOT}/benchmark-results/lab-qa-manifest-$(date +%s)}"
RESULTS="${OUT_DIR}/results.tsv"
LOG="${OUT_DIR}/run.log"

# Checks that need the Windows PC (manifest: the WinVM01 block and the Tier B remote probe).
WINVM_IDS=(SWG-ID-01 SWG-ID-02 SWG-ID-03 SWG-ID-05 SWG-ML-01 SWG-ML-05 SWG-POL-09)
[[ "${RUN_PHASE5:-0}" == "1" ]] && WINVM_IDS+=(SWG-ID-07)

echo "==> QA manifest without the Windows PC: SKIP_WINVM=1; Tier B destructive drills: ${destructive_note}"

set +e
"${MANIFEST}"
manifest_rc=$?
set -e

mkdir -p "${OUT_DIR}"
summarise() {
  echo "==> QA manifest without the Windows PC: summary (manifest exit ${manifest_rc})"
  local rc="${manifest_rc}" id statuses wrong n_pass n_fail n_warn n_skip other_skips
  if [[ ! -s "${RESULTS}" ]]; then
    echo "RESULT: FAIL: no results file at ${RESULTS}; nothing can be said about this run."
    [[ "${rc}" -ne 0 ]] || rc=1
    return "${rc}"
  fi

  # Each Windows PC id must be a SKIP row. No row: add one. Any other status: say so and fail.
  wrong=()
  for id in "${WINVM_IDS[@]}"; do
    statuses="$(awk -F'\t' -v id="${id}" '$2 == id { print $1 }' "${RESULTS}" | sort -u | tr '\n' ' ')"
    if [[ -z "${statuses// /}" ]]; then
      printf 'SKIP\t%s\t%s\n' "${id}" "Windows PC not used (SKIP_WINVM=1); row added by run-lab-qa-manifest-skip-winvm.sh, the manifest prints none" >>"${RESULTS}"
    elif [[ "${statuses}" != "SKIP " ]]; then
      wrong+=("${id}=${statuses% }")
      printf 'SKIP\t%s\t%s\n' "${id}" "Windows PC not used (SKIP_WINVM=1); the manifest reported ${statuses% }: not a Windows PC result" >>"${RESULTS}"
    fi
  done

  count() { awk -F'\t' -v s="$1" 'NR > 1 && $1 == s { n++ } END { print n + 0 }' "${RESULTS}"; }
  n_pass="$(count PASS)"; n_fail="$(count FAIL)"; n_warn="$(count WARN)"; n_skip="$(count SKIP)"
  echo "PASS=${n_pass} FAIL=${n_fail} WARN=${n_warn} SKIP=${n_skip}   results: ${RESULTS}"
  if [[ "${n_fail}" -gt 0 ]]; then
    echo "FAIL rows:"
    awk -F'\t' 'NR > 1 && $1 == "FAIL" { print "  " $2 "  " $3 }' "${RESULTS}"
  fi
  if [[ "${n_warn}" -gt 0 ]]; then
    echo "WARN rows (the manifest uses WARN for several failed checks: read them):"
    awk -F'\t' 'NR > 1 && $1 == "WARN" { print "  " $2 "  " $3 }' "${RESULTS}"
  fi
  echo "SKIP, Windows PC not used (${#WINVM_IDS[@]} checks, not proven by this run, never PASS): ${WINVM_IDS[*]}"
  other_skips="$(awk -F'\t' -v w=" ${WINVM_IDS[*]} " 'NR > 1 && $1 == "SKIP" && index(w, " " $2 " ") == 0 { print $2 }' "${RESULTS}" | sort -u | tr '\n' ' ')"
  echo "SKIP, other reasons: ${other_skips:-none}"

  if [[ "${#wrong[@]}" -gt 0 ]]; then
    echo "RESULT: FAIL: a Windows PC check was reported as something other than SKIP although SKIP_WINVM=1: ${wrong[*]}"
    echo "        If a verify-winvm-* script ran, the Windows PC may have been enrolled or revoked: check it."
    [[ "${rc}" -ne 0 ]] || rc=1
  elif [[ "${n_fail}" -gt 0 ]]; then
    echo "RESULT: FAIL: ${n_fail} FAIL row(s). Windows PC checks SKIPPED: ${#WINVM_IDS[@]}."
    [[ "${rc}" -ne 0 ]] || rc=1
  elif [[ "${rc}" -ne 0 ]]; then
    echo "RESULT: FAIL: the manifest stopped with exit ${rc}."
  else
    echo "RESULT: no FAIL row; ${n_warn} WARN; ${#WINVM_IDS[@]} Windows PC checks SKIPPED and not proven here. This is NOT an all-green run."
  fi
  return "${rc}"
}
set +e
summarise 2>&1 | tee -a "${LOG}"
exit "${PIPESTATUS[0]}"

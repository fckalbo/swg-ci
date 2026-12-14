#!/usr/bin/env bash
# Tests for scripts/appliance/run-lab-qa-manifest-skip-winvm.sh. No SSH, no appliance, no network:
# everything runs in a throwaway tree with stand-ins.
#
#   A. The REAL run-lab-qa-manifest.sh, copied into the tree, with a Windows PC that "answers"
#      (ping stand-in returns 0) and trip-wires in place of the verify-winvm-* scripts:
#        - through the wrapper: no trip-wire fires, the seven Windows PC ids are SKIP rows;
#        - control, manifest alone: the enrol and the revoke trip-wires DO fire (the trap is real,
#          and this test can see it), and the manifest exits 0 with FAIL rows.
#   B. A stand-in manifest, to drive the wrapper's summary and exit status case by case.
#   C. The real SSH force-command script (paths pointed at the tree): break-glass lets the
#      wrapper through, read-only does not, an environment assignment as first word never passes.
#
#   TMPDIR=<dir> bash tests/scripts/test_run_lab_qa_manifest_skip_winvm.sh
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WRAPPER="${REPO}/scripts/appliance/run-lab-qa-manifest-skip-winvm.sh"
MANIFEST="${REPO}/scripts/appliance/run-lab-qa-manifest.sh"
FORCE="${REPO}/scripts/ops/ssh-appliance-force-command.sh"
SB="$(mktemp -d)"
trap 'rm -rf "${SB}"' EXIT

WINVM_IDS=(SWG-ID-01 SWG-ID-02 SWG-ID-03 SWG-ID-05 SWG-ML-01 SWG-ML-05 SWG-POL-09)
checks=0
ok() { checks=$((checks + 1)); echo "ok   $*"; }
die() { echo "FAIL $*" >&2; exit 1; }
has() { grep -qF -- "$2" "$1" || die "$3 (missing: $2)"; }
hasnt() { if grep -qF -- "$2" "$1"; then die "$3 (found: $2)"; fi; }
status_of() { awk -F'\t' -v id="$2" '$2 == id { print $1 }' "$1" | sort -u | tr '\n' ' '; }

[[ -x "${WRAPPER}" ]] || die "wrapper missing or not executable: ${WRAPPER}"
[[ "$(git -C "${REPO}" ls-files -s -- scripts/appliance/run-lab-qa-manifest-skip-winvm.sh 2>/dev/null | cut -c1-6)" != "100644" ]] \
  || die "the wrapper is tracked without the executable bit: the SSH allow-list would exec nothing"
ok "wrapper is executable"

# ---------------------------------------------------------------------------------------------
# A. the real manifest in a sealed tree
# ---------------------------------------------------------------------------------------------
A="${SB}/a"
mkdir -p "${A}/root/scripts/appliance" "${A}/bin" "${A}/tmp"
cp "${MANIFEST}" "${WRAPPER}" "${A}/root/scripts/appliance/"
TRIP="${A}/tripwire.log"
: >"${TRIP}"
for t in verify-winvm-proxy.sh verify-winvm-agent.sh verify-winvm-revoke.sh verify-winvm-programdata.sh ensure-pilot-lan-forward.sh run-tier-b-winvm-remote.py; do
  printf '#!/usr/bin/env bash\necho "%s" >>"%s"\nexit 0\n' "${t}" "${TRIP}" >"${A}/root/scripts/appliance/${t}"
  chmod +x "${A}/root/scripts/appliance/${t}"
done
# The only programs the manifest can reach: plain tools by link, everything that would touch a
# network, a container or a VM by stand-in. A tool that is not here is "command not found".
for tool in bash env date mkdir tee grep head tail mktemp rm touch cat tr sed awk dirname sort cut wc chmod cp; do
  ln -s "$(command -v "${tool}")" "${A}/bin/${tool}"
done
NETLOG="${A}/net.log"
: >"${NETLOG}"
mk() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"${A}/bin/$1"; chmod +x "${A}/bin/$1"; }
mk ping    "echo \"ping \$*\" >>\"${NETLOG}\"; exit 0"                       # the Windows PC answers
mk curl    "echo \"curl\" >>\"${NETLOG}\"; case \" \$* \" in *' -w '*) printf 000;; esac; exit 0"
mk docker  "exit 1"
mk nc      "exit 1"
mk sleep   "exit 0"
mk python3 "echo sandbox-not-a-token; exit 0"                                # generate_jwt.py stand-in
run_sealed() { # <out file> <command...>   (cwd and PATH sealed; no HOME, no proxy variables)
  local out="$1" rc=0 i; shift
  ( cd "${A}/root" && env -i PATH="${A}/bin" TMPDIR="${A}/tmp" HOME="${A}/tmp" "$@" ) >"${out}" 2>&1 || rc=$?
  # The manifest writes its output through a background tee: give its last line time to land.
  for i in 1 2 3 4 5 6 7 8 9 10; do grep -q '^Log: ' "${out}" && break; sleep 0.2; done
  return "${rc}"
}

# A1. through the wrapper
set +e
run_sealed "${A}/wrapper.out" OUT_DIR="${A}/out-wrapper" ./scripts/appliance/run-lab-qa-manifest-skip-winvm.sh
rc_wrapper=$?
set -e
R="${A}/out-wrapper/results.tsv"
[[ -s "${R}" ]] || { cat "${A}/wrapper.out" >&2; die "A1: the manifest wrote no results.tsv"; }
has "${NETLOG}" "ping " "A1: the manifest did not even probe the Windows PC (test set-up is wrong)"
[[ ! -s "${TRIP}" ]] || die "A1: a Windows PC script ran although the wrapper set SKIP_WINVM=1: $(tr '\n' ' ' <"${TRIP}")"
ok "A1 real manifest via wrapper: PC answers ping, no verify-winvm-* script ran"
for id in "${WINVM_IDS[@]}"; do
  [[ "$(status_of "${R}" "${id}")" == "SKIP " ]] || die "A1: ${id} is '$(status_of "${R}" "${id}")', want exactly SKIP"
done
ok "A1 the seven Windows PC ids are SKIP rows, none is PASS"
has "${R}" $'SKIP\tSWG-ID-01\tWinVM01 skipped' "A1: SWG-ID-01 is not the manifest's own SKIP_WINVM row (the switch did not reach it)"
has "${R}" $'SKIP\tSWG-ML-01\tSKIP_WINVM=1' "A1: SWG-ML-01 is not the manifest's own SKIP_WINVM row"
has "${R}" $'SKIP\tSWG-POL-09\tSKIP_WINVM=1' "A1: SWG-POL-09 is not the manifest's own SKIP_WINVM row"
ok "A1 the switch reached the real manifest (its own SKIP_WINVM rows are there)"
has "${R}" $'SKIP\tSWG-ID-03\tWindows PC not used (SKIP_WINVM=1); row added by' "A1: SWG-ID-03 row not added"
has "${R}" $'SKIP\tSWG-ID-05\tWindows PC not used (SKIP_WINVM=1); row added by' "A1: SWG-ID-05 row not added"
ok "A1 SWG-ID-03 and SWG-ID-05 (no row from the manifest) are added as SKIP"
has "${A}/wrapper.out" "SKIP, Windows PC not used (7 checks, not proven by this run, never PASS): ${WINVM_IDS[*]}" "A1: summary does not name the skipped ids"
has "${A}/out-wrapper/run.log" "SKIP, Windows PC not used (7 checks" "A1: summary is not in run.log"
# The sealed tree has no sidecar: the real manifest writes FAIL rows. The wrapper must not hide them.
grep -q $'^FAIL\t' "${R}" || die "A1: expected FAIL rows in the sealed tree (set-up changed?)"
[[ "${rc_wrapper}" -eq 1 ]] || die "A1: FAIL rows present but the wrapper exited ${rc_wrapper}"
has "${A}/wrapper.out" "RESULT: FAIL:" "A1: no RESULT: FAIL line"
ok "A1 FAIL rows make the wrapper exit 1 (the manifest alone exits 0, see A2)"

# A2. control: the manifest alone, same tree, same answering PC
: >"${TRIP}"
set +e
run_sealed "${A}/plain.out" OUT_DIR="${A}/out-plain" ./scripts/appliance/run-lab-qa-manifest.sh
rc_plain=$?
set -e
has "${TRIP}" "verify-winvm-agent.sh" "A2: control did not run the enrol script: this test could not see the trap"
has "${TRIP}" "verify-winvm-revoke.sh" "A2: control did not run the revoke script"
has "${A}/out-plain/results.tsv" $'PASS\tSWG-ID-05\trevoke blocks heartbeat' "A2: control has no revoke row"
ok "A2 control without the wrapper: the enrol AND revoke scripts run when the PC answers"
grep -q $'^FAIL\t' "${A}/out-plain/results.tsv" || die "A2: expected FAIL rows"
[[ "${rc_plain}" -eq 0 ]] || die "A2: the manifest now exits ${rc_plain} with FAIL rows: update the wrapper's header and this test"
hasnt "${A}/plain.out" "PASS=" "A2: the manifest now prints a summary: update the wrapper"
ok "A2 finding kept visible: the manifest alone exits 0 with FAIL rows and prints no summary"
hasnt "${A}/out-plain/results.tsv" "SWG-QA-AUDIT-REBUILD" "A2: the audit-rebuild block now runs: update the report"
has "${A}/plain.out" "if AUDIT_LIVE=1 .venv/bin/pytest tests/audit-rebuild/" "A2: the audit-rebuild block is no longer echoed as text"
ok "A2 finding kept visible: the audit-rebuild block is printed as text, never run"

# ---------------------------------------------------------------------------------------------
# B. a stand-in manifest: the wrapper's summary and exit status
# ---------------------------------------------------------------------------------------------
B="${SB}/b"
mkdir -p "${B}/root/scripts/appliance" "${B}/home"
cp "${WRAPPER}" "${B}/root/scripts/appliance/"
cat >"${B}/root/scripts/appliance/run-lab-qa-manifest.sh" <<'EOF'
#!/usr/bin/env bash
# Stand-in manifest: records what it was given, writes the rows the scenario asks for.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
{
  echo "SKIP_WINVM=${SKIP_WINVM:-<unset>}"
  echo "TIERB_RUN_DESTRUCTIVE=${TIERB_RUN_DESTRUCTIVE:-<unset>}"
  echo "OUT_DIR=${OUT_DIR:-<unset>}"
  echo "ARGS=$*"
} >"${ROOT}/seen.env"
case "${SCENARIO:-clean}" in
  noresults) exit 0 ;;
esac
mkdir -p "${OUT_DIR}"
R="${OUT_DIR}/results.tsv"
printf 'STATUS\tID\tDETAIL\n' >"${R}"
row() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"${R}"; }
row PASS SWG-OPS-01 "deploy/runtime drift gate"
row PASS SWG-MGT-02 "health ok"
row SKIP SWG-MGT-14 "ADMIN_UI_SCHEME=http"
row SKIP SWG-ID-01 "WinVM01 skipped"
row SKIP SWG-ID-02 "WinVM01 skipped"
row SKIP SWG-ML-01 "SKIP_WINVM=1"
row SKIP SWG-ML-05 "SKIP_WINVM=1"
case "${SCENARIO:-clean}" in
  clean)       row SKIP SWG-POL-09 "SKIP_WINVM=1" ;;
  warn)        row SKIP SWG-POL-09 "SKIP_WINVM=1"; row WARN SWG-MGT-08 "audit chain verify failed" ;;
  fail)        row SKIP SWG-POL-09 "SKIP_WINVM=1"; row FAIL SWG-POL-08 "proxy allow 0" ;;
  pol09pass)   row PASS SWG-POL-09 "goblin RBI auto gate only" ;;
  enrolran)    row SKIP SWG-POL-09 "SKIP_WINVM=1"; row PASS SWG-ID-02 "agent enroll ok" ;;
  exit3)       row SKIP SWG-POL-09 "SKIP_WINVM=1"; exit 3 ;;
esac
EOF
chmod +x "${B}/root/scripts/appliance/run-lab-qa-manifest.sh"
run_b() { # <scenario> [wrapper args...]  -> sets B_RC, output in ${B}/out.txt, results in ${B}/out/results.tsv
  local scenario="$1"; shift
  rm -rf "${B}/out" "${B}/root/seen.env"
  set +e
  ( cd "${B}/root" && env -u TIERB_RUN_DESTRUCTIVE -u SKIP_WINVM -u RUN_PHASE5 SCENARIO="${scenario}" OUT_DIR="${B}/out" \
      ./scripts/appliance/run-lab-qa-manifest-skip-winvm.sh "$@" ) >"${B}/out.txt" 2>&1
  B_RC=$?
  set -e
}

run_b clean
[[ "${B_RC}" -eq 0 ]] || { cat "${B}/out.txt" >&2; die "B clean: exit ${B_RC}"; }
has "${B}/root/seen.env" "SKIP_WINVM=1" "B clean: the manifest did not receive SKIP_WINVM=1"
has "${B}/root/seen.env" "TIERB_RUN_DESTRUCTIVE=<unset>" "B clean: the wrapper changed TIERB_RUN_DESTRUCTIVE without being asked"
has "${B}/root/seen.env" "ARGS=" "B clean: unexpected arguments reached the manifest"
has "${B}/out.txt" "PASS=2 FAIL=0 WARN=0 SKIP=8" "B clean: counts (2 PASS, 8 SKIP = 1 other + 5 from the manifest + 2 added)"
has "${B}/out.txt" "SKIP, Windows PC not used (7 checks, not proven by this run, never PASS): ${WINVM_IDS[*]}" "B clean: skipped ids not listed"
has "${B}/out.txt" "SKIP, other reasons: SWG-MGT-14" "B clean: other SKIP rows not listed"
has "${B}/out.txt" "This is NOT an all-green run." "B clean: exit 0 must be explained"
for id in "${WINVM_IDS[@]}"; do
  [[ "$(status_of "${B}/out/results.tsv" "${id}")" == "SKIP " ]] || die "B clean: ${id} is '$(status_of "${B}/out/results.tsv" "${id}")'"
done
if grep -iE 'all (checks )?(green|pass)' "${B}/out.txt" | grep -qv 'NOT an all-green run'; then die "B clean: the output claims all green"; fi
ok "B clean run: switch delivered, 7 ids SKIP by name, exit 0 explained as not all green"

run_b clean --no-destructive
has "${B}/root/seen.env" "TIERB_RUN_DESTRUCTIVE=0" "B --no-destructive: TIERB_RUN_DESTRUCTIVE=0 not delivered"
has "${B}/root/seen.env" "SKIP_WINVM=1" "B --no-destructive: SKIP_WINVM lost"
[[ "${B_RC}" -eq 0 ]] || die "B --no-destructive: exit ${B_RC}"
ok "B --no-destructive also delivers TIERB_RUN_DESTRUCTIVE=0"

run_b clean --something-else
[[ "${B_RC}" -eq 2 && ! -e "${B}/root/seen.env" ]] || die "B unknown argument: exit ${B_RC}, manifest ran=$([[ -e "${B}/root/seen.env" ]] && echo yes || echo no)"
ok "B unknown argument: exit 2, manifest not started"

run_b warn
[[ "${B_RC}" -eq 0 ]] || die "B warn: exit ${B_RC}"
has "${B}/out.txt" "  SWG-MGT-08  audit chain verify failed" "B warn: WARN row not shown"
ok "B WARN rows are listed by id"

run_b fail
[[ "${B_RC}" -eq 1 ]] || die "B fail: a FAIL row must give exit 1, got ${B_RC}"
has "${B}/out.txt" "  SWG-POL-08  proxy allow 0" "B fail: FAIL row not shown"
has "${B}/out.txt" "RESULT: FAIL: 1 FAIL row(s). Windows PC checks SKIPPED: 7." "B fail: result line"
ok "B a FAIL row gives exit 1 although the manifest exits 0"

run_b pol09pass
[[ "${B_RC}" -eq 1 ]] || die "B pol09pass: a skip reported as PASS must give exit 1, got ${B_RC}"
has "${B}/out.txt" "reported as something other than SKIP although SKIP_WINVM=1: SWG-POL-09=PASS" "B pol09pass: not called out"
has "${B}/out/results.tsv" $'SKIP\tSWG-POL-09\tWindows PC not used (SKIP_WINVM=1); the manifest reported PASS' "B pol09pass: corrective SKIP row missing"
ok "B a skipped Windows PC check reported as PASS (SWG-POL-09 'auto gate only') is called out, exit 1"

run_b enrolran
[[ "${B_RC}" -eq 1 ]] || die "B enrolran: exit ${B_RC}"
has "${B}/out.txt" "SWG-ID-02=PASS SKIP" "B enrolran: not called out"
has "${B}/out.txt" "the Windows PC may have been enrolled or revoked" "B enrolran: no warning to check the PC"
ok "B a Windows PC check that ran despite the switch is called out, exit 1"

run_b exit3
[[ "${B_RC}" -eq 3 ]] || die "B exit3: the manifest's exit status must be kept, got ${B_RC}"
ok "B the manifest's own non-zero exit status is kept"

run_b noresults
[[ "${B_RC}" -eq 1 ]] || die "B noresults: no results file must give exit 1, got ${B_RC}"
has "${B}/out.txt" "RESULT: FAIL: no results file" "B noresults: not said"
ok "B no results file: exit 1 (a run that cannot be read is not a pass)"

# ---------------------------------------------------------------------------------------------
# C. the SSH allow-list (real script, three path constants pointed at the tree)
# ---------------------------------------------------------------------------------------------
C="${SB}/c"
mkdir -p "${C}/run"
grep -q '^ROOT="/home/swg/swg-project"$' "${FORCE}" || die "C: force-command ROOT line changed: update this test"
grep -q '^MODE_FILE="/run/ai-swg/ssh-mode"$' "${FORCE}" || die "C: force-command MODE_FILE line changed"
grep -q '^STATE_FILE="/var/lib/ai-swg/host-agent/ssh_mode.json"$' "${FORCE}" || die "C: force-command STATE_FILE line changed"
sed -e "s|^ROOT=\"/home/swg/swg-project\"\$|ROOT=\"${B}/root\"|" \
    -e "s|^MODE_FILE=\"/run/ai-swg/ssh-mode\"\$|MODE_FILE=\"${C}/run/ssh-mode\"|" \
    -e "s|^STATE_FILE=\"/var/lib/ai-swg/host-agent/ssh_mode.json\"\$|STATE_FILE=\"${C}/run/absent.json\"|" \
    "${FORCE}" >"${C}/force.sh"
[[ "$(diff "${FORCE}" "${C}/force.sh" | grep -c '^[<>]')" -eq 6 ]] || die "C: more than the three path lines differ"
ssh_as() { # <mode> <original command>  -> sets C_RC, output in ${C}/out.txt
  echo "$1" >"${C}/run/ssh-mode"
  rm -rf "${B}/out" "${B}/root/seen.env"
  set +e
  ( cd / && env -u TIERB_RUN_DESTRUCTIVE -u SKIP_WINVM HOME="${B}/home" SCENARIO=clean OUT_DIR="${B}/out" \
      SSH_ORIGINAL_COMMAND="$2" bash "${C}/force.sh" ) >"${C}/out.txt" 2>&1
  C_RC=$?
  set -e
}

ssh_as breakglass './scripts/appliance/run-lab-qa-manifest-skip-winvm.sh'
[[ "${C_RC}" -eq 0 ]] || { cat "${C}/out.txt" >&2; die "C break-glass: wrapper refused or failed (exit ${C_RC})"; }
has "${B}/root/seen.env" "SKIP_WINVM=1" "C break-glass: the manifest did not get the switch"
ok "C break-glass lets './scripts/appliance/run-lab-qa-manifest-skip-winvm.sh' through; the switch arrives"

ssh_as breakglass './scripts/appliance/run-lab-qa-manifest-skip-winvm.sh --no-destructive'
[[ "${C_RC}" -eq 0 ]] || die "C break-glass --no-destructive: exit ${C_RC}"
has "${B}/root/seen.env" "TIERB_RUN_DESTRUCTIVE=0" "C break-glass: --no-destructive did not arrive"
ok "C break-glass passes the --no-destructive argument"

ssh_as breakglass 'SKIP_WINVM=1 ./scripts/appliance/run-lab-qa-manifest.sh'
[[ "${C_RC}" -ne 0 && ! -e "${B}/root/seen.env" ]] || die "C: an environment assignment as first word was accepted"
has "${C}/out.txt" "Command not permitted" "C: no refusal text"
ok "C break-glass refuses 'SKIP_WINVM=1 ./scripts/...' (why the wrapper exists)"

ssh_as readonly './scripts/appliance/run-lab-qa-manifest-skip-winvm.sh'
[[ "${C_RC}" -ne 0 && ! -e "${B}/root/seen.env" ]] || die "C read-only: the wrapper ran in read-only mode"
has "${C}/out.txt" "Command not permitted" "C read-only: no refusal text"
ok "C read-only mode refuses the wrapper (it is not on the read-only menu: break-glass is required)"

grep -qF '/home/swg/swg-project/scripts/*)' "${FORCE}" || die "C: the absolute-path form is no longer on the break-glass list"
ok "C the absolute form /home/swg/swg-project/scripts/appliance/... is on the break-glass list too (read, not run)"

echo "PASS: ${checks} checks"

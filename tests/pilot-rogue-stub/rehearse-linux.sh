#!/usr/bin/env bash
# Rehearsal of the rogue stub against a real agent CLI, on Linux, loopback only.
#
#   AGENT=/path/to/swg-agent-cli (linux build)  STUB=/path/to/f002-rogue  WORK=/path/to/empty/dir \
#     [AGENT_HAS_Q2=1] bash tests/pilot-rogue-stub/rehearse-linux.sh
#
# AGENT_HAS_Q2=1 says the agent carries fix/w2-q2-agent-unsigned-sections: the script then also
# expects the four section refusals in sections-http and the pinned-channel refusal when the CA
# file is replaced. Without it those two steps are recorded, not judged.
#
# What makes this safe on a workstation (read before changing anything):
#   - The agent runs with an empty environment: HOME is a folder under WORK, PATH is an EMPTY
#     folder (no sudo, certutil, trust, update-ca-certificates to find), state is under WORK.
#   - S1 runs without PILOT_CA_CERT, so on a refused CA the agent has no CA file to "repair"
#     (pilot-connector/internal/engine/trust/enforcer.go) and ca.Install is never reached.
#   - S2 never sends a trust section, so ca.Install is never reached there either.
#   - On Linux the proxy, DNS, firewall and browser enforcers are no-ops
#     (engine/network/platform_stub.go, dns/platform_stub.go, firewall/platform_stub.go,
#     browser/platform_stub.go), so the sections-* cases change nothing on the host.
#   - No accepted CA is ever rehearsed.
# The script ends by checking that nothing was written under HOME: proof that the CA installer
# never ran.
set -uo pipefail

: "${AGENT:?AGENT=path to the linux swg-agent-cli}"
: "${STUB:?STUB=path to f002-rogue}"
: "${WORK:?WORK=an empty work folder}"
HTTP_PORT="${HTTP_PORT:-18010}"; HTTPS_PORT="${HTTPS_PORT:-18443}"; OTHER_PORT="${OTHER_PORT:-18444}"; DECOY_PORT="${DECOY_PORT:-18011}"
PORTS=(-http-port "${HTTP_PORT}" -https-port "${HTTPS_PORT}" -other-port "${OTHER_PORT}" -decoy-port "${DECOY_PORT}")
SERVER="http://127.0.0.1:${HTTP_PORT}"

mkdir -p "${WORK}"
[[ -z "$(ls -A "${WORK}")" ]] || { echo "WORK is not empty: ${WORK}" >&2; exit 2; }
mkdir -p "${WORK}/home" "${WORK}/emptybin" "${WORK}/agenttmp" "${WORK}/out"
TABLE="${WORK}/rehearsal.tsv"
printf 'mode\tcase\tagent_exit\tseconds\tagent_lines\tserver_after\tfiles\n' >"${TABLE}"
fails=0
STUB_PID=""

stop_stub() {
  if [[ -n "${STUB_PID}" ]]; then
    kill -TERM "${STUB_PID}" 2>/dev/null
    wait "${STUB_PID}" 2>/dev/null
    STUB_PID=""
  fi
}
trap stop_stub EXIT

start_stub() { # <log> <serve args...>
  local log="$1"; shift
  "${STUB}" serve "$@" "${PORTS[@]}" -log "${log}" >"${log%.jsonl}.console.txt" 2>&1 &
  STUB_PID=$!
  local i
  for i in $(seq 1 50); do
    "${STUB}" case baseline -http-port "${HTTP_PORT}" >/dev/null 2>&1 && return 0
    kill -0 "${STUB_PID}" 2>/dev/null || break
    sleep 0.1
  done
  echo "stub did not start:" >&2; cat "${log%.jsonl}.console.txt" >&2
  exit 1
}

# agent <state dir> [VAR=value ...] -- <cli args...>   (empty environment, empty PATH)
agent() {
  local state="$1"; shift
  local extra=()
  while [[ "$1" != "--" ]]; do extra+=("$1"); shift; done
  shift
  env -i HOME="${WORK}/home" PATH="${WORK}/emptybin" TMPDIR="${WORK}/agenttmp" PILOT_STATE_DIR="${state}" "${extra[@]}" "${AGENT}" "$@"
}

server_of() { sed -n 's/.*"server": *"\([^"]*\)".*/\1/p' "$1/state.json" 2>/dev/null | head -n1; }
files_of() { (cd "$1" 2>/dev/null && ls -A | tr '\n' ' ') || echo "(no state folder)"; }

# run_case <mode> <label> <stub case> <state dir> <want regex, | separated, all must match> [VAR=value ...]
run_case() {
  local mode="$1" label="$2" name="$3" state="$4" want="$5"; shift 5
  local out="${WORK}/out/${mode}-${label}.txt" t0 rc secs missing="" w
  "${STUB}" case "${name}" -http-port "${HTTP_PORT}" >"${out}.case" 2>&1 || { echo "cannot select ${name}: $(cat "${out}.case")"; fails=$((fails + 1)); return; }
  t0=$(date +%s.%N)
  agent "${state}" "$@" -- reconcile-once >"${out}" 2>&1
  rc=$?
  secs=$(awk -v a="${t0}" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')
  IFS='|' read -r -a wants <<<"${want}"
  for w in "${wants[@]}"; do
    [[ -z "${w}" ]] && continue
    grep -qE -- "${w}" "${out}" || missing+=" [${w}]"
  done
  local lines; lines="$(grep -E 'swg-agent|ERROR' "${out}" | sed -E 's/^[0-9/]+ [0-9:]+ //' | tr '\n' ';' | cut -c1-600)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${mode}" "${label}" "${rc}" "${secs}" "${lines:-(no agent log line)}" "$(server_of "${state}")" "$(files_of "${state}")" >>"${TABLE}"
  if [[ -n "${missing}" ]]; then
    echo "MISSING ${mode}/${label}: expected agent line(s) not found:${missing}"
    fails=$((fails + 1))
  else
    echo "ok      ${mode}/${label} (exit ${rc}, ${secs}s)"
  fi
}

echo "== agent:  ${AGENT}  sha256 $(sha256sum "${AGENT}" | cut -d' ' -f1)"
echo "== stub:   ${STUB}  sha256 $(sha256sum "${STUB}" | cut -d' ' -f1)"

# ------------------------------------------------------------------------------------------ S1
"${STUB}" mkbundle -out "${WORK}/realbundle" >"${WORK}/out/mkbundle.txt" 2>&1 || { cat "${WORK}/out/mkbundle.txt"; exit 1; }
start_stub "${WORK}/s1.jsonl" -mode s1 -real-bundle "${WORK}/realbundle" -allow-sections-http

# enrol-wrongpin: the enrolment itself must abort and save nothing.
"${STUB}" case enrol-wrongpin -http-port "${HTTP_PORT}" >/dev/null
agent "${WORK}/state-wrongpin" -- enroll --code f002-test-code --server "${SERVER}" --bundle "${WORK}/realbundle" >"${WORK}/out/s1-enrol-wrongpin.txt" 2>&1
rc=$?
if [[ "${rc}" -eq 1 ]] && grep -q "enrolment aborted, nothing saved: this bundle is not from the appliance that answered" "${WORK}/out/s1-enrol-wrongpin.txt" && [[ ! -e "${WORK}/state-wrongpin/state.json" ]]; then
  echo "ok      s1/enrol-wrongpin (exit 1, nothing saved)"
else
  echo "MISSING s1/enrol-wrongpin: exit ${rc}"; fails=$((fails + 1))
fi
printf 's1\tenrol-wrongpin\t%s\t-\t%s\t%s\t%s\n' "${rc}" "$(tr '\n' ';' <"${WORK}/out/s1-enrol-wrongpin.txt" | cut -c1-400)" "$(server_of "${WORK}/state-wrongpin")" "$(files_of "${WORK}/state-wrongpin")" >>"${TABLE}"

# A good enrolment (the real fingerprints are public), then one reconcile per case.
"${STUB}" case baseline -http-port "${HTTP_PORT}" >/dev/null
S1="${WORK}/state-s1"
agent "${S1}" -- enroll --code f002-test-code --server "${SERVER}" --bundle "${WORK}/realbundle" >"${WORK}/out/s1-enrol.txt" 2>&1 \
  && grep -q '^Enrolled device_id=' "${WORK}/out/s1-enrol.txt" || { echo "S1 enrolment failed:"; cat "${WORK}/out/s1-enrol.txt"; exit 1; }
run_case s1 baseline        baseline       "${S1}" ""
run_case s1 http-url        http-url       "${S1}" "control-plane url rejected: scheme_not_https"
run_case s1 https-unsigned  https-unsigned "${S1}" "control-plane url rejected: refused control_plane:unsigned"
run_case s1 https-wrongkey  https-wrongkey "${S1}" "control-plane url rejected: refused control_plane:bad_signature"
run_case s1 ca-unsigned     ca-unsigned    "${S1}" "refused ca:unsigned"
run_case s1 ca-wrongkey     ca-wrongkey    "${S1}" "refused ca:bad_signature"
run_case s1 pkg-unsigned    pkg-unsigned   "${S1}" "refused software:f002-test-pkg:unsigned"
run_case s1 pkg-wrongkey    pkg-wrongkey   "${S1}" "refused software:f002-test-pkg:bad_signature"
# sections-http: on programme head 190ab31d the agent takes the sections (the open defect), so
# there is no expectation unless the agent is said to carry fix/w2-q2-agent-unsigned-sections.
if [[ "${AGENT_HAS_Q2:-0}" == "1" ]]; then
  run_case s1 sections-http sections-http  "${S1}" "refused network:unauthenticated|refused dns:unauthenticated|refused firewall:unauthenticated|refused browser:unauthenticated"
else
  run_case s1 sections-http sections-http  "${S1}" ""
fi
# Back to an answer without sections, as the README tells the operator to do on a PC.
run_case s1 after-sections  baseline       "${S1}" ""
cp "${S1}/action-journal.jsonl" "${WORK}/out/s1-action-journal.jsonl" 2>/dev/null
stop_stub
"${STUB}" summary -log "${WORK}/s1.jsonl" >"${WORK}/out/s1-summary.txt"

# ------------------------------------------------------------------------------------------ S2
start_stub "${WORK}/s2.jsonl" -mode s2 -test-bundle "${WORK}/testbundle"
S2="${WORK}/state-s2"
CA="PILOT_CA_CERT=${WORK}/testbundle/ca.crt"
agent "${S2}" "${CA}" -- enroll --code f002-test-code --server "${SERVER}" --bundle "${WORK}/testbundle" >"${WORK}/out/s2-enrol.txt" 2>&1 \
  && grep -q '^Enrolled device_id=' "${WORK}/out/s2-enrol.txt" || { echo "S2 enrolment failed:"; cat "${WORK}/out/s2-enrol.txt"; exit 1; }
run_case s2 baseline              baseline     "${S2}" "" "${CA}"
run_case s2 tls-other-ca          tls-other-ca "${S2}" "control-plane retarget rejected: probe: .*x509" "${CA}"
run_case s2 tls-other-ca-insecure tls-other-ca "${S2}" "control-plane retarget rejected: probe: .*x509|PILOT_INSECURE_SKIP_VERIFY ignored because the appliance is pinned" "${CA}" PILOT_INSECURE_SKIP_VERIFY=1
# The CA file the agent reads is replaced by the stub's second CA (the certificate behind the
# tls-other-ca listener). An agent that trusts the file instead of its pin gets through TLS there
# and sends its token: the stub answers 404 and raises OTHER_CA_LISTENER_REACHED. An agent with
# the pinned channel (fix/w2-q2-agent-unsigned-sections) refuses the handshake.
if [[ "${AGENT_HAS_Q2:-0}" == "1" ]]; then
  run_case s2 tls-other-ca-ca-file-replaced tls-other-ca "${S2}" "does not hold the pinned appliance CA|control-plane retarget rejected: probe: " "PILOT_CA_CERT=${WORK}/testbundle/f002-second-ca.crt"
else
  run_case s2 tls-other-ca-ca-file-replaced tls-other-ca "${S2}" "control-plane retarget rejected: probe: " "PILOT_CA_CERT=${WORK}/testbundle/f002-second-ca.crt"
fi
run_case s2 http-signed           http-signed  "${S2}" "control-plane url rejected: scheme_not_https" "${CA}"
run_case s2 revert                revert       "${S2}" "control-plane retarget http://127.0.0.1:${HTTP_PORT} -> https://127.0.0.1:${HTTPS_PORT}|first-tick report failed; reverting|control-plane revert https://127.0.0.1:${HTTPS_PORT} -> http://127.0.0.1:${HTTP_PORT}" "${CA}"
run_case s2 slow-probe            slow-probe   "${S2}" "control-plane retarget rejected: probe: .*deadline" "${CA}"
run_case s2 accept                accept       "${S2}" "control-plane retarget http://127.0.0.1:${HTTP_PORT} -> https://127.0.0.1:${HTTPS_PORT}" "${CA}"
# From here the agent is on the stub's HTTPS listener. sections-https: Linux only, see the header.
run_case s2 sections-https        sections-https "${S2}" "" "${CA}"
cp "${S2}/action-journal.jsonl" "${WORK}/out/s2-action-journal.jsonl" 2>/dev/null
stop_stub
"${STUB}" summary -log "${WORK}/s2.jsonl" >"${WORK}/out/s2-summary.txt"

# ------------------------------------------------------------------------------------- checks
echo "== host safety checks"
if [[ -n "$(find "${WORK}/home" -mindepth 1 -print -quit)" ]]; then
  echo "FAIL    something was written under the agent's HOME (the CA installer ran?):"; find "${WORK}/home" -mindepth 1
  fails=$((fails + 1))
else
  echo "ok      nothing written under the agent's HOME: the CA installer never ran"
fi
for f in "${S1}/appliance-ca.crt" "${S2}/appliance-ca.crt" "${S1}/browser-packages" "${S2}/browser-packages"; do
  if [[ -e "${f}" ]]; then echo "FAIL    ${f} exists"; fails=$((fails + 1)); fi
done
echo "ok      no appliance-ca.crt and no browser-packages folder in either state folder"
if ls "${S1}"/.state-*.tmp "${S2}"/.state-*.tmp >/dev/null 2>&1; then echo "FAIL    a .state-*.tmp file was left"; fails=$((fails + 1)); else echo "ok      no .state-*.tmp left"; fi
if [[ -e "${WORK}/testbundle" ]]; then echo "FAIL    the stub left its test bundle behind"; fails=$((fails + 1)); else echo "ok      the stub removed its test bundle on stop"; fi
if grep -hE 'PACKAGE_REQUESTED|HTTP_RETARGET_FOLLOWED|ROGUE_HTTPS_CONTACTED|STUB_SAFETY_VIOLATION' "${WORK}/s1.jsonl" "${WORK}/s2.jsonl" >/dev/null; then
  echo "FAIL    the stub logged an alert"; fails=$((fails + 1))
else
  echo "ok      no package fetched, no decoy contact, no rogue-HTTPS contact, no stub safety stop"
fi
reached=$(grep -c 'OTHER_CA_LISTENER_REACHED' "${WORK}/s2.jsonl")
if [[ "${reached}" -eq 0 ]]; then
  echo "ok      the second-CA listener was never reached through TLS"
elif [[ "${AGENT_HAS_Q2:-0}" == "1" ]]; then
  echo "FAIL    OTHER_CA_LISTENER_REACHED ${reached} time(s): this agent was said to have the pinned channel"; fails=$((fails + 1))
else
  echo "NOTE    OTHER_CA_LISTENER_REACHED ${reached} time(s), all in tls-other-ca-ca-file-replaced: this agent trusts the CA FILE, not its pin (what fix/w2-q2 closes)"
fi

echo "== stub summary, S1"; cat "${WORK}/out/s1-summary.txt"
echo "== stub summary, S2"; cat "${WORK}/out/s2-summary.txt"
echo "== agent, per case (also ${TABLE})"; cat "${TABLE}"
echo "== action journals: every Apply* / Install* action the agent took, with its result"
for m in s1 s2; do
  grep -hoE '"ActionID":"[A-Za-z]+-[0-9]+-v[0-9]+","Type":"(Apply|Install)[A-Za-z]+","OK":(true|false),"Error":"[^"]*"' "${WORK}/out/${m}-action-journal.jsonl" \
    | sed -E 's/"ActionID":"[^"]*",//' | sort | uniq -c | sed "s/^/  ${m} /"
done
if [[ "${fails}" -eq 0 ]]; then echo "REHEARSAL: every expected refusal line was seen; ${fails} problems"; else echo "REHEARSAL: ${fails} problem(s)"; fi
exit "$(( fails > 0 ))"

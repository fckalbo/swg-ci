#!/usr/bin/env bash
# W9 Goblin pins (RULING (CTO) Q-GOBLIN-BRIDGE (B); RULINGS (CTO) W9 ROUND 2 Q-R2-DIE (B) and
# Q-R2-RUNNING (A)): the stack start migrates the Goblin session bridge. A box made before 572d823
# has the goblin-sessions bridge with container-to-container traffic (ICC) on; the 572d823 compose
# file declares it off and the 572d823 goblin-control refuses an ICC-on bridge
# (third_party/goblin/control/network.py). Docker cannot change ICC on an existing bridge, so
# amastan-stack-up removes it before Goblin starts and lets compose make it again:
#   - only the project's goblin-sessions network, by the name compose gives it (no pattern match);
#   - an inspect that fails or cannot be read leaves the bridge (logged), never removes it;
#   - this stack's own Goblin containers on it (compose project AND service label) are stopped;
#     anything else attached (a session, an unlabelled or foreign container, a label half-match)
#     leaves the bridge and the log says, in plain words, what to do;
#   - removed only when ICC is not off and nothing is attached, before the final up; re-made by
#     compose (never `docker network create` by hand);
#   - whenever the bridge is not known to have ICC off after that (a refusal, an unknown state, a
#     failed stop, remove or re-make), every service but the Goblin ones starts, and one line says
#     safe browsing is off and why. Goblin never starts on an ICC-on bridge.
#   - RULINGS (CTO) W9 BUNDLE FIX ROUND 2 READY, Q-R2-HOLD-RUNNING (A): on any hold (the cases
#     above, and a compose model that cannot be read) this stack's own running Goblin containers
#     (compose project AND service label) are stopped, so safe browsing is really off; a container
#     that is not ours is never touched. A failed stop is logged and the hold stays.
# Fake docker on PATH only (as the other amastan-stack-up tests); never the real daemon.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
if [[ ${SWG_TEST_MARKER_INNER:-0} != 1 ]]; then
  exec env SWG_TEST_MARKER_INNER=1 "$REPO_ROOT/tests/productization/with_disposable_marker.sh" bash "${BASH_SOURCE[0]}" "$@"
fi
STACK_SRC="$REPO_ROOT/packaging/image/files/amastan-stack-up"
LIB_SRC="$REPO_ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

bash -n "$STACK_SRC"

mkdir -p "$T/bin" "$T/opt/amastan/scripts/appliance" "$T/opt/amastan/scripts/productization" "$T/etc/amastan" "$T/state"
cp "$REPO_ROOT/scripts/appliance/lib-sso-enabled.sh" "$T/opt/amastan/scripts/appliance/"
cp "$REPO_ROOT/scripts/productization/amastan-test-env.sh" "$T/opt/amastan/scripts/productization/"
cat >"$T/prepare-lib.sh" <<EOF
source "$LIB_SRC"
amastan_stack_prepare() { :; }
EOF

# Fake docker. Networks are files: \$S/net/<name> holds what `network inspect <name>` prints
# (\$S/inspect_rc overrides its exit); `network ls` lists the file names (\$S/ls_rc overrides);
# `network rm` exits \$S/rm_rc and, on 0, deletes the file. `inspect --format ... <id>` prints
# \$S/ctr/<id> (a container's labels; absent: exit 1). `stop` exits \$S/stop_rc and, on 0, writes
# \$S/after_stop.json as the network the model names, and the stopped ids leave \$S/running.
# `ps -q --filter label=com.docker.compose.project=<p>` prints the ids in \$S/running whose labels
# carry that project (\$S/ps_unfiltered: every id; \$S/ps_rc overrides its exit); any other filter
# prints nothing. `compose config --format json` prints \$S/config.json (from the \$S/config_fail_at-th
# call on it exits 1); `compose config --services` prints \$S/services (\$S/services_rc overrides);
# `compose up --no-start` (the re-make) exits \$S/remake_rc and, on 0, writes \$S/remade.json as that
# network. Every other `compose up` (the final one) exits 0.
cat >"$T/bin/docker" <<'EOF'
#!/usr/bin/env bash
S="${FAKE_STATE:?}"
echo "$*" >>"$S/calls.log"
rc_of() { cat "$S/$1" 2>/dev/null || echo 0; }
case "$1" in
  compose)
    shift
    nostart=0
    for a in "$@"; do [[ $a == --no-start ]] && nostart=1; done
    while [[ $# -gt 0 ]]; do
      case "$1" in
        config)
          if [[ ${2:-} == --services ]]; then
            rc=$(rc_of services_rc); [[ $rc == 0 ]] && cat "$S/services"; exit "$rc"
          fi
          n=$(($(cat "$S/config_n" 2>/dev/null || echo 0) + 1)); echo "$n" >"$S/config_n"
          if [[ -f $S/config_fail_at ]] && ((n >= $(cat "$S/config_fail_at"))); then exit 1; fi
          cat "$S/config.json"; exit 0 ;;
        up)
          if ((nostart)); then
            rc=$(rc_of remake_rc)
            if [[ $rc == 0 ]]; then cp "$S/remade.json" "$S/net/$(cat "$S/net_name")"; fi
            exit "$rc"
          fi
          exit 0 ;;
        ps)
          shift; q=""; svc=""
          while [[ $# -gt 0 ]]; do
            case "$1" in -q) q=1 ;; -a) ;; --format) shift ;; *) svc=$1 ;; esac
            shift
          done
          if [[ -n $q ]]; then echo "cid-$svc"; else printf 'haproxy|running|healthy|0\nenvoy-a|running|healthy|0\n'; fi
          exit 0 ;;
      esac
      shift
    done
    exit 2 ;;
  network)
    case "$2" in
      ls) rc=$(rc_of ls_rc); [[ $rc == 0 ]] && ls -1 "$S/net"; exit "$rc" ;;
      inspect)
        name=${*: -1}
        [[ -f $S/net/$name ]] || exit 1
        rc=$(rc_of inspect_rc); [[ $rc == 0 ]] && cat "$S/net/$name"; exit "$rc" ;;
      rm)
        rc=$(rc_of rm_rc); [[ $rc == 0 ]] && rm -f "$S/net/$3"; exit "$rc" ;;
      create) exit 0 ;;
    esac
    exit 0 ;;
  inspect)
    id=${*: -1}
    [[ -f $S/ctr/$id ]] || exit 1
    cat "$S/ctr/$id"; exit 0 ;;
  stop)
    rc=$(rc_of stop_rc)
    if [[ $rc == 0 && -f $S/after_stop.json ]]; then cp "$S/after_stop.json" "$S/net/$(cat "$S/net_name")"; fi
    if [[ $rc == 0 ]]; then
      shift
      for id in "$@"; do grep -vx -- "$id" "$S/running" >"$S/running.tmp" || true; mv "$S/running.tmp" "$S/running"; done
    fi
    exit "$rc" ;;
  ps)
    shift; proj=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --filter)
          case "$2" in
            label=com.docker.compose.project=*) proj=${2#label=com.docker.compose.project=} ;;
            *) exit 0 ;;
          esac
          shift ;;
      esac
      shift
    done
    rc=$(rc_of ps_rc); [[ $rc == 0 ]] || exit "$rc"
    while read -r id; do
      [[ -n $id ]] || continue
      if [[ -f $S/ps_unfiltered ]] || grep -qF "\"com.docker.compose.project\":\"$proj\"" "$S/ctr/$id" 2>/dev/null; then echo "$id"; fi
    done <"$S/running"
    exit 0 ;;
esac
exit 0
EOF
chmod +x "$T/bin/docker"

cat >"$T/etc/amastan/runtime.env" <<EOF
SWG_COMPOSE_CMD="$T/bin/docker compose -p amastan-community -f docker-compose.yml --profile appliance"
EOF

run() {
  FAKE_STATE="$T/state" \
  AMASTAN_MGMT_EGRESS_DIR="$T/run/amastan/egress" \
  AMASTAN_HOST_FIREWALL_SCRIPT="$T/no-host-firewall" \
  AMASTAN_STACK_ROOT="$T/opt/amastan" \
  AMASTAN_STACK_RUNTIME="$T/etc/amastan/runtime.env" \
  AMASTAN_STACK_MANIFEST="$T/none.json" \
  AMASTAN_STACK_DOCKER="$T/bin/docker" \
  AMASTAN_STACK_PREPARE_LIB="$T/prepare-lib.sh" \
  AMASTAN_STACK_ENVOY_WAIT_SECONDS=1 \
  AMASTAN_STACK_POLL_SECONDS=1 \
  bash "$STACK_SRC" 2>&1
}

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
calls() { paste -sd'|' "$T/state/calls.log"; }

# The rendered model: Goblin on, the session network named <name> by compose, ICC declared off
# (the 572d823 compose file), the Goblin services, sidecar-a and haproxy.
model() { # name [icc-opt-json] [extra network keys]
  local name=$1 icc=${2-'"com.docker.network.bridge.enable_icc":"false",'}
  cat >"$T/state/config.json" <<JSON
{"name":"amastan-community",
 "services":{
  "goblin-volume-init":{"network_mode":"none"},
  "goblin-runner":{"networks":{"goblin-runner":null}},
  "goblin-control":{"networks":{"goblin-sessions":{"ipv4_address":"172.30.0.3"},"goblin-hop":null}},
  "goblin-proxy":{"networks":{"goblin-sessions":{"ipv4_address":"172.30.0.2"}}},
  "goblin-turn":{"networks":{"goblin-sessions":null}},
  "haproxy":{"networks":{"default":null}},
  "sidecar-a":{"networks":{"default":null,"goblin-hop":null}}},
 "networks":{
  "goblin-sessions":{"name":"$name","driver":"bridge",${3:-}
    "driver_opts":{${icc}"com.docker.network.bridge.name":"goblin-sess0"}},
  "goblin-hop":{"name":"amastan-community_goblin-hop"},
  "default":{"name":"amastan-community_default"}}}
JSON
  printf '%s' "$name" >"$T/state/net_name"
}
# What `network inspect` prints for a bridge. icc: on|off; containers: a JSON object body.
bridge() { # name icc [containers] [project] [network-label]
  local name=$1 icc=$2 cont=${3:-} proj=${4:-amastan-community} lbl=${5:-goblin-sessions} opt=""
  [[ $icc == off ]] && opt='"com.docker.network.bridge.enable_icc":"false",'
  printf '[{"Name":"%s","Id":"abc","Driver":"bridge","Options":{%s"com.docker.network.bridge.name":"goblin-sess0"},"Labels":{"com.docker.compose.network":"%s","com.docker.compose.project":"%s"},"Containers":{%s}}]\n' \
    "$name" "$opt" "$lbl" "$proj" "$cont"
}
# A container: its id, the name the network shows, and its labels (project, service; "" = none).
ctr() { # id project service
  if [[ -z $2$3 ]]; then echo '{}' >"$T/state/ctr/$1"; return; fi
  printf '{"com.docker.compose.project":"%s","com.docker.compose.service":"%s"}\n' "$2" "$3" >"$T/state/ctr/$1"
}
reset() {
  rm -rf "$T/state"
  mkdir -p "$T/state/net" "$T/state/ctr"
  : >"$T/state/calls.log"
  : >"$T/state/running"
  printf '%s\n' goblin-control goblin-proxy goblin-runner goblin-turn goblin-volume-init haproxy sidecar-a >"$T/state/services"
  model goblin-sessions
  bridge goblin-sessions off >"$T/state/remade.json"
  bridge goblin-sessions on >"$T/state/after_stop.json"
}
no_rm() { ! grep -q '^network rm' "$T/state/calls.log" || fail "$1: a network was removed: $(calls)"; }
no_remake() { ! grep -q -- '--no-start' "$T/state/calls.log" || fail "$1: a re-make ran: $(calls)"; }
no_stop() { ! grep -q '^stop' "$T/state/calls.log" || fail "$1: a container was stopped: $(calls)"; }
never_by_hand() { ! grep -q '^network create' "$T/state/calls.log" || fail "$1: a network was made by hand: $(calls)"; }
final_up() { grep -n -- ' up -d --no-build --pull never' "$T/state/calls.log" | tail -n1; }
# The final up starts everything (Goblin included).
full_up() {
  local up; up=$(final_up) || fail "$1: no final up: $(calls)"
  [[ $up == *' up -d --no-build --pull never' ]] || fail "$1: the final up names services: $up"
}
# Q-R2-DIE (B): the final up starts every service but the Goblin ones; the log says why.
held_up() {
  local up; up=$(final_up) || fail "$1: no final up (the rest of the stack must start): $(calls)"
  [[ $up == *' up -d --no-build --pull never haproxy sidecar-a' ]] || fail "$1: the final up is not the stack minus Goblin: $up"
  [[ $up != *goblin* ]] || fail "$1: the final up starts a Goblin service: $up"
  [[ $out == *"safe browsing (the remote browser) is off: "* ]] || fail "$1: no plain line that safe browsing is off: $out"
  [[ $out == *"the console shows the remote browser as unavailable"* ]] || fail "$1: the line does not say where it shows: $out"
}
# Q-R2-HOLD-RUNNING (A): the only stop is of exactly these ids (this stack's own Goblin containers).
stopped_only() { # what ids...
  local what=$1; shift
  local want="stop $*" got
  got=$(grep '^stop' "$T/state/calls.log" | tail -n1) || fail "$what: this stack's own Goblin containers ($*) not stopped: $(calls)"
  [[ $got == "$want" ]] || fail "$what: stopped other than this stack's own Goblin containers: '$got' (want '$want')"
  # No stop, ever, names a container that is not ours.
  local line id
  while read -r line; do
    for id in ${line#stop}; do [[ " $* " == *" $id "* ]] || fail "$what: $id was stopped (not ours): $(calls)"; done
  done < <(grep '^stop' "$T/state/calls.log")
  [[ ! -f $T/state/stop_rc ]] || return 0
  for id in "$@"; do ! grep -qx -- "$id" "$T/state/running" || fail "$what: $id still running"; done
}
ATTACHED_SESSION='"c1":{"Name":"goblin-control","IPv4Address":"172.30.0.3/24"},"c2":{"Name":"goblin-sess-7f3a","IPv4Address":"172.30.0.130/24"}'
ATTACHED_OWN='"c1":{"Name":"goblin-control","IPv4Address":"172.30.0.3/24"},"c3":{"Name":"goblin-proxy","IPv4Address":"172.30.0.2/24"}'

# 1. ICC on, nothing attached: removed by its exact name, re-made by compose (the Goblin services
#    on it, no deps, no start), before the final up, which starts everything.
reset
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
bridge goblin-sessions-old on >"$T/state/net/goblin-sessions-old"
bridge amastan-community_goblin-sessions on >"$T/state/net/amastan-community_goblin-sessions"
out=$(run) || fail "the migration made the start fail: $out"
grep -qx 'network rm goblin-sessions' "$T/state/calls.log" || fail "goblin-sessions not removed by its exact name: $(calls)"
[[ $(grep -c '^network rm' "$T/state/calls.log") == 1 ]] || fail "another network was removed: $(calls)"
grep -qE '^network inspect (.* )?(goblin-sessions-old|amastan-community_goblin-sessions)$' "$T/state/calls.log" \
  && fail "a network with a similar name was inspected: $(calls)"
remake=$(grep -n -- 'up --no-start' "$T/state/calls.log" | head -n1) || fail "no compose re-make: $(calls)"
[[ $remake == *' --no-start --no-deps --no-build --pull never goblin-control goblin-proxy goblin-turn' ]] || fail "re-make argv: $remake"
rm_line=$(grep -n '^network rm goblin-sessions$' "$T/state/calls.log" | cut -d: -f1)
up_line=$(final_up | cut -d: -f1)
[[ -n $up_line && $rm_line -lt ${remake%%:*} && ${remake%%:*} -lt $up_line ]] || fail "not before the final up: $(calls)"
full_up "case 1"; never_by_hand "case 1"; no_stop "case 1"
[[ -f $T/state/net/goblin-sessions-old && -f $T/state/net/amastan-community_goblin-sessions ]] || fail "a similar name was touched"
[[ $out == *"goblin-sessions"*"made again by compose with ICC off"* ]] || fail "no plain-words line for the re-make: $out"
[[ $out != *"safe browsing"* ]] || fail "a working migration says safe browsing is off: $out"
echo "PASS: ICC on, nothing attached -> removed by exact name, re-made by compose before Goblin starts"

# 2. Already ICC off (a box on 572d823): nothing to do, whatever is attached.
reset
bridge goblin-sessions off "$ATTACHED_SESSION" >"$T/state/net/goblin-sessions"
out=$(run) || fail "ICC off made the start fail: $out"
no_rm "ICC off"; no_remake "ICC off"; no_stop "ICC off"; full_up "ICC off"
echo "PASS: ICC already off -> left as it is, everything starts"

# 3. Q-R2-RUNNING (A) own only: this stack's own Goblin containers are stopped, then the bridge is
#    removed and re-made, and everything starts.
reset
bridge goblin-sessions on "$ATTACHED_OWN" >"$T/state/net/goblin-sessions"
ctr c1 amastan-community goblin-control
ctr c3 amastan-community goblin-proxy
out=$(run) || fail "own Goblin containers made the start fail: $out"
stop_line=$(grep -n '^stop' "$T/state/calls.log" | head -n1) || fail "own containers not stopped: $(calls)"
[[ ${stop_line#*:} == 'stop c1 c3' ]] || fail "stopped other than this stack's own Goblin containers: $stop_line"
rm_line=$(grep -n '^network rm goblin-sessions$' "$T/state/calls.log" | cut -d: -f1) || fail "not removed after the stop: $(calls)"
remake=$(grep -n -- 'up --no-start' "$T/state/calls.log" | head -n1 | cut -d: -f1) || fail "not re-made: $(calls)"
[[ ${stop_line%%:*} -lt $rm_line && $rm_line -lt $remake && $remake -lt $(final_up | cut -d: -f1) ]] || fail "order stop, rm, re-make, up: $(calls)"
full_up "own only"
[[ $out == *"stopping this stack's own Goblin containers on it (goblin-control goblin-proxy)"* ]] || fail "the stop is not said: $out"
echo "PASS: own Goblin containers only -> stopped, then removed and re-made"

# 4. Refusals: a session, a foreign container, a label half-match (either label), an unlabelled
#    one, a container whose labels cannot be read. The bridge is not removed, the log names the
#    containers and the admin steps, and the stack minus Goblin starts. Q-R2-HOLD-RUNNING (A): the
#    hold stops this stack's own running Goblin containers (here goblin-control, and goblin-proxy
#    for "foreign"); the other container, running too, is never stopped.
for who in session foreign half-project half-service unlabelled unreadable; do
  reset
  ctr c1 amastan-community goblin-control
  own=(c1)
  case $who in
    session) cont=$ATTACHED_SESSION; ctr c2 "" "" ; other=goblin-sess-7f3a; oid=c2 ;;
    foreign) cont=$ATTACHED_OWN',"c4":{"Name":"nginx-x"}'; ctr c3 amastan-community goblin-proxy; ctr c4 someone-else nginx; other=nginx-x; oid=c4; own=(c1 c3) ;;
    half-project) cont='"c1":{"Name":"goblin-control"},"c5":{"Name":"goblin-proxy-2"}'; ctr c5 someone-else goblin-proxy; other=goblin-proxy-2; oid=c5 ;;
    half-service) cont='"c1":{"Name":"goblin-control"},"c6":{"Name":"amastan-community-sidecar-a-1"}'; ctr c6 amastan-community sidecar-a; other=amastan-community-sidecar-a-1; oid=c6 ;;
    unlabelled) cont='"c1":{"Name":"goblin-control"},"c7":{"Name":"stray"}'; ctr c7 "" ""; other=stray; oid=c7 ;;
    unreadable) cont='"c1":{"Name":"goblin-control"},"c8":{"Name":"gone"}'; other=gone; oid=c8 ;;
  esac
  printf '%s\n' "${own[@]}" "$oid" >"$T/state/running"
  bridge goblin-sessions on "$cont" >"$T/state/net/goblin-sessions"
  out=$(run) || fail "$who attached made the start fail: $out"
  stopped_only "$who" "${own[@]}"; no_rm "$who"; no_remake "$who"
  grep -qx -- "$oid" "$T/state/running" || fail "$who: the container that is not ours ($oid) was stopped"
  [[ $out == *"stopped this stack's own Goblin containers"* ]] || fail "$who: the hold's stop is not said: $out"
  [[ $out == *"$other"* ]] || fail "$who: the container is not named: $out"
  [[ $out == *"docker stop"*"$other"* && $out == *"systemctl restart amastan-stack"* ]] || fail "$who: no admin steps: $out"
  [[ $out == *"It is left as it is"* ]] || fail "$who: does not say the bridge was left: $out"
  held_up "$who"
done
echo "PASS: session / foreign / half-match / unlabelled / unreadable attached -> left, steps logged, stack minus Goblin"

# 5. The own containers cannot be stopped, or something is still on the bridge after the stop.
for how in stop-fails still-attached; do
  reset
  bridge goblin-sessions on "$ATTACHED_OWN" >"$T/state/net/goblin-sessions"
  ctr c1 amastan-community goblin-control
  ctr c3 amastan-community goblin-proxy
  printf '%s\n' c1 c3 >"$T/state/running"
  case $how in
    stop-fails) echo 1 >"$T/state/stop_rc" ;;
    still-attached) bridge goblin-sessions on '"c9":{"Name":"late"}' >"$T/state/after_stop.json" ;;
  esac
  out=$(run) || fail "$how made the start fail: $out"
  no_rm "$how"; no_remake "$how"; held_up "$how"
  stopped_only "$how" c1 c3
  if [[ $how == stop-fails ]]; then
    # Q-R2-HOLD-RUNNING (A): the hold's stop fails too: said plainly, and the hold stays.
    [[ $(grep -c '^stop' "$T/state/calls.log") == 2 ]] || fail "$how: the hold did not try to stop our own Goblin: $(calls)"
    [[ $out == *"the old Goblin may still be running"* ]] || fail "$how: a failed stop under the hold is not said: $out"
  fi
done
echo "PASS: stop failed / still attached after the stop -> left, own Goblin stopped (or said), stack minus Goblin"

# 6. The inspect fails, or prints what cannot be read, or another network: left, logged, and the
#    stack minus Goblin starts (the bridge is not known to have ICC off).
for bad in fail garbage empty two wrong-name other-project other-label not-bridge; do
  reset
  bridge goblin-sessions on >"$T/state/net/goblin-sessions"
  case $bad in
    fail) echo 1 >"$T/state/inspect_rc" ;;
    garbage) echo 'not json {' >"$T/state/net/goblin-sessions" ;;
    empty) echo '[]' >"$T/state/net/goblin-sessions" ;;
    two) { bridge goblin-sessions on | sed 's/]$//'; echo ','; bridge goblin-sessions on | sed 's/^\[//'; } | tr -d '\n' >"$T/state/net/goblin-sessions.tmp"
         mv "$T/state/net/goblin-sessions.tmp" "$T/state/net/goblin-sessions" ;;
    wrong-name) bridge goblin-sessions-x on >"$T/state/net/goblin-sessions" ;;
    other-project) bridge goblin-sessions on "" someone-else >"$T/state/net/goblin-sessions" ;;
    other-label) bridge goblin-sessions on "" amastan-community other >"$T/state/net/goblin-sessions" ;;
    not-bridge) bridge goblin-sessions on | sed 's/"Driver":"bridge"/"Driver":"macvlan"/' >"$T/state/net/goblin-sessions.tmp"
                mv "$T/state/net/goblin-sessions.tmp" "$T/state/net/goblin-sessions" ;;
  esac
  out=$(run) || fail "inspect $bad made the start fail: $out"
  no_rm "inspect $bad"; no_remake "inspect $bad"; no_stop "inspect $bad"
  [[ $out == *"goblin-sessions"*"left as it is"* ]] || fail "inspect $bad: no plain-words line: $out"
  held_up "inspect $bad"
done
echo "PASS: inspect failed / unreadable / not this project's bridge -> left, logged, stack minus Goblin"

# 7. `network ls` fails: left, logged, stack minus Goblin.
reset
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
echo 1 >"$T/state/ls_rc"
out=$(run) || fail "ls failure made the start fail: $out"
no_rm "ls failed"; no_remake "ls failed"
[[ $out == *"left as it is"* ]] || fail "ls failed: not logged: $out"
held_up "ls failed"
echo "PASS: network list failed -> left, logged, stack minus Goblin"

# 8. No goblin-sessions on the box, only similar names: nothing touched (compose makes it).
reset
bridge goblin-sessions-old on >"$T/state/net/goblin-sessions-old"
bridge xgoblin-sessions on >"$T/state/net/xgoblin-sessions"
out=$(run) || fail "an absent bridge made the start fail: $out"
no_rm "absent"; no_remake "absent"; full_up "absent"
grep -qE '^network inspect (.* )?(goblin-sessions-old|xgoblin-sessions)$' "$T/state/calls.log" && fail "absent: a similar name was inspected: $(calls)"
echo "PASS: absent bridge, similar names -> nothing touched"

# 9. Q-R2-DIE (B): the re-make fails, or makes a bridge with ICC still on: the start goes on with
#    every service but the Goblin ones; never by hand, never ICC on.
for how in fails icc-on; do
  reset
  bridge goblin-sessions on >"$T/state/net/goblin-sessions"
  case $how in
    fails) echo 1 >"$T/state/remake_rc" ;;
    icc-on) bridge goblin-sessions on >"$T/state/remade.json" ;;
  esac
  out=$(run) || fail "re-make $how made the whole start fail (the rest must start): $out"
  never_by_hand "re-make $how"
  held_up "re-make $how"
done
echo "PASS: re-make failed / still ICC on -> the stack minus Goblin starts, safe browsing off said"

# 10. The name compose gives it (GOBLIN_SESSION_NETWORK=rbi-sess): only that one.
reset
model rbi-sess
bridge rbi-sess off >"$T/state/remade.json"
bridge rbi-sess on >"$T/state/net/rbi-sess"
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
out=$(run) || fail "a renamed bridge made the start fail: $out"
grep -qx 'network rm rbi-sess' "$T/state/calls.log" || fail "rbi-sess not removed: $(calls)"
grep -q '^network rm goblin-sessions' "$T/state/calls.log" && fail "goblin-sessions removed though the model names rbi-sess: $(calls)"
full_up "renamed"
echo "PASS: the name the model gives -> only that network"

# 11. The model does not declare ICC off (an older compose file): nothing to migrate to.
reset
model goblin-sessions ''
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
out=$(run) || fail "an older model made the start fail: $out"
no_rm "older model"; no_remake "older model"; full_up "older model"
echo "PASS: the model keeps ICC on -> left as it is"

# 12. An external network, or Goblin off (no service on it): not ours to remove.
reset
model goblin-sessions '"com.docker.network.bridge.enable_icc":"false",' '"external":true,'
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
out=$(run) || fail "an external network made the start fail: $out"
no_rm "external"; no_remake "external"; full_up "external"
reset
printf '{"name":"amastan-community","services":{"sidecar-a":{"networks":{"default":null}}},"networks":{"default":{"name":"amastan-community_default"}}}' >"$T/state/config.json"
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
out=$(run) || fail "Goblin off made the start fail: $out"
no_rm "goblin off"; no_remake "goblin off"; full_up "goblin off"
grep -q '^network inspect goblin-sessions' "$T/state/calls.log" && fail "goblin off: the bridge was inspected: $(calls)"
echo "PASS: external network / Goblin off -> nothing touched"

# 13. The remove fails: left, logged, no re-make, stack minus Goblin.
reset
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
echo 1 >"$T/state/rm_rc"
out=$(run) || fail "a failed remove made the start fail: $out"
no_remake "rm failed"
[[ $out == *"left as it is"* ]] || fail "rm failed: not logged: $out"
held_up "rm failed"
echo "PASS: remove failed -> left, logged, stack minus Goblin"

# 14. Q-R2-HOLD-RUNNING (A), an unknown state (the inspect fails) with this stack's own Goblin
#     running: stopped (both labels), the bridge left, the stack minus Goblin. A container of
#     another project and one of this project's non-Goblin services run too and are never stopped,
#     even when Docker's project filter lets everything through (ps_unfiltered).
for filt in filtered unfiltered; do
  reset
  bridge goblin-sessions on >"$T/state/net/goblin-sessions"
  echo 1 >"$T/state/inspect_rc"
  ctr c1 amastan-community goblin-control
  ctr c3 amastan-community goblin-proxy
  ctr c4 someone-else goblin-proxy
  ctr c6 amastan-community sidecar-a
  ctr c7 "" ""
  printf '%s\n' c1 c4 c3 c6 c7 >"$T/state/running"
  [[ $filt == filtered ]] || : >"$T/state/ps_unfiltered"
  out=$(run) || fail "unknown state ($filt) made the start fail: $out"
  no_rm "unknown $filt"; no_remake "unknown $filt"; held_up "unknown $filt"
  stopped_only "unknown $filt" c1 c3
  for id in c4 c6 c7; do grep -qx "$id" "$T/state/running" || fail "unknown $filt: $id (not ours) was stopped"; done
  [[ $out == *"stopped this stack's own Goblin containers"* ]] || fail "unknown $filt: the stop is not said: $out"
done
echo "PASS: unknown state with our own Goblin running -> stopped by both labels, nothing else, stack minus Goblin"

# 15. The compose model cannot be read at the migration (the egress gate read it just before):
#     a hold too. Our own Goblin is found without the model, by the project of SWG_COMPOSE_CMD's
#     -p (as COMPOSE runs) and the service label, and stopped; the services but the Goblin ones
#     come from `compose config --services`. When that cannot be read either, the start fails
#     (nothing to start without Goblin), after the stop.
reset
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
echo 2 >"$T/state/config_fail_at"
ctr c1 amastan-community goblin-control
ctr c4 someone-else goblin-control
ctr c6 amastan-community sidecar-a
printf '%s\n' c1 c4 c6 >"$T/state/running"
out=$(run) || fail "an unreadable model made the start fail: $out"
[[ $(cat "$T/state/config_n") -ge 2 ]] || fail "unreadable model: the migration did not read the model: $(calls)"
grep -q -- '--filter label=com.docker.compose.project=amastan-community' "$T/state/calls.log" || fail "unreadable model: our Goblin not looked up by the -p project: $(calls)"
stopped_only "unreadable model" c1
for id in c4 c6; do grep -qx "$id" "$T/state/running" || fail "unreadable model: $id (not ours) was stopped"; done
no_rm "unreadable model"; no_remake "unreadable model"; held_up "unreadable model"
[[ $out == *"the compose model could not be read"* ]] || fail "unreadable model: not said: $out"
echo "PASS: unreadable model -> our Goblin stopped by label (-p project), stack minus Goblin"

reset
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
echo 2 >"$T/state/config_fail_at"
echo 1 >"$T/state/services_rc"
ctr c1 amastan-community goblin-control
printf '%s\n' c1 >"$T/state/running"
if out=$(run); then fail "an unreadable model and service list: the start went on (Goblin would start): $out"; fi
stopped_only "unreadable model and services" c1
final_up >/dev/null && fail "unreadable model and services: a final up ran: $(calls)"
[[ $out == *"safe browsing is off"* ]] || fail "unreadable model and services: not said: $out"
echo "PASS: unreadable model and service list -> our Goblin stopped, the start fails"

# No -p in SWG_COMPOSE_CMD and the model unreadable: the project is unknown, so nothing is
# stopped (never a guess); said plainly, and the hold stays.
reset
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
echo 2 >"$T/state/config_fail_at"
ctr c1 amastan-community goblin-control
printf '%s\n' c1 >"$T/state/running"
cp "$T/etc/amastan/runtime.env" "$T/runtime.env.keep"
printf 'SWG_COMPOSE_CMD="%s compose -f docker-compose.yml --profile appliance"\n' "$T/bin/docker" >"$T/etc/amastan/runtime.env"
out=$(run) || { cp "$T/runtime.env.keep" "$T/etc/amastan/runtime.env"; fail "no -p and an unreadable model made the start fail: $out"; }
cp "$T/runtime.env.keep" "$T/etc/amastan/runtime.env"
no_stop "unknown project"; held_up "unknown project"
[[ $out == *"compose project name is unknown"*"the old Goblin may still be running"* ]] || fail "unknown project: not said: $out"
echo "PASS: unreadable model, no -p -> nothing guessed or stopped, said, stack minus Goblin"

# 16. Under a hold the running list cannot be read: said, the hold stays.
reset
bridge goblin-sessions on >"$T/state/net/goblin-sessions"
echo 1 >"$T/state/inspect_rc"
echo 1 >"$T/state/ps_rc"
out=$(run) || fail "a failed container list made the start fail: $out"
no_stop "ps failed"; held_up "ps failed"
[[ $out == *"the old Goblin may still be running"* ]] || fail "ps failed: not said: $out"
echo "PASS: running list unreadable under a hold -> said, stack minus Goblin"

echo "OK: amastan-stack-up Goblin session bridge migration"

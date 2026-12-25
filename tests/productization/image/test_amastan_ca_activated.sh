#!/usr/bin/env bash
# W2-PF11 (proof attempt 4, K12): after a CA activation the root-side step
# (amastan-ca-activated, started by amastan-ca-activated.path when the certificate manager writes
# its marker certs/.ca-rotate/activated) re-signs Goblin's certificate under the live CA, restarts
# goblin-control and goblin-proxy when their certificate is newer than their start, and reloads
# HAProxy (:8443) when its certificate file changed since it last loaded it. It is idempotent,
# logs one line, takes no input from the marker or anything a container can write, and the stack
# start runs the same check. With a stubbed docker (no product stack).
set -euo pipefail
umask 022
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ACTION="$REPO_ROOT/packaging/image/files/amastan-ca-activated"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
command -v openssl >/dev/null || fail "openssl needed"

new_box() { # new_box NAME: /opt/amastan + /etc/amastan(/goblin) + a stub docker under $W/NAME
  local R=$W/$1 O
  O=$R/opt/amastan
  mkdir -p "$O/certs/.ca-rotate" "$O/config/goblin" "$R/etc/amastan/goblin" "$R/bin" "$R/run"
  cp -a "$REPO_ROOT/scripts" "$O/"
  # Old CA signs Goblin's certificate and the :8443 file; the live CA is a new one.
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$R/old.key" -out "$R/old.crt" -days 30 \
    -subj "/CN=Old CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$O/certs/ca.key" -out "$O/certs/ca.crt" -days 30 \
    -subj "/CN=New CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  local g=$R/etc/amastan/goblin san="DNS:goblin-control,IP:10.0.3.15"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$g/tls.key" -subj /CN=goblin-hop -out "$R/g.csr" 2>/dev/null
  printf 'subjectAltName=%s\n' "$san" >"$R/g.ext"
  openssl x509 -req -in "$R/g.csr" -CA "$R/old.crt" -CAkey "$R/old.key" -set_serial 0x01 -days 30 -extfile "$R/g.ext" -out "$g/tls.crt" 2>/dev/null
  cp "$R/old.crt" "$g/ca.crt"; cp "$R/old.crt" "$g/hop-ca.crt"; cp "$R/old.crt" "$O/config/goblin/hop-ca.crt"
  echo pem >"$O/certs/sidecar-8443.pem"
  cat >"$R/etc/amastan/runtime.env" <<EOF
SWG_DATA_IP='10.0.3.15'
SWG_COMPOSE_CMD='$R/bin/docker compose -p proj -f docker-compose.yml --profile appliance'
EOF
  # The containers started an hour ago, before any of this.
  local svc
  for svc in goblin-control goblin-proxy haproxy; do date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%S.%NZ >"$R/started-cid-$svc"; done
  touch -d '-2 hours' "$O/certs/sidecar-8443.pem" "$g/tls.crt"
  cat >"$R/bin/docker" <<EOF
#!/usr/bin/env bash
R='$R'
EOF
  cat >>"$R/bin/docker" <<'EOF'
echo "$*" >>"$R/calls.log"
case "$1" in
  compose)
    shift; while [[ $# -gt 0 ]]; do case "$1" in -p|-f|--profile) shift 2 ;; ps) shift; break ;; *) shift ;; esac; done
    [[ ${1:-} == -q ]] && shift
    for s in "$@"; do [[ -f $R/started-cid-$s ]] && echo "cid-$s"; done
    exit 0 ;;
  inspect)
    [[ $2 == -f && $3 == '{{.State.StartedAt}}' ]] || exit 1
    cat "$R/started-$4" ;;
  restart) date -u +%Y-%m-%dT%H:%M:%S.%NZ >"$R/started-$2"; echo "RESTART $2" >>"$R/events.log" ;;
  kill) [[ $2 == -s && $3 == USR2 ]] || exit 1; echo "RELOAD $4" >>"$R/events.log" ;;
  *) exit 1 ;;
esac
EOF
  chmod +x "$R/bin/docker"
}

run_action() { # run_action NAME [args...]: the root-side step as amastan-ca-activated.service runs it
  local R=$W/$1; shift
  # W9-SEC1: the step's root, runtime, docker and the library's CA followers' state directory are
  # test-gated (honoured only under the disposable-VM marker): the step runs under it.
  env -i PATH="$R/bin:/usr/bin:/bin" HOME="$R" TMPDIR="$R" AMASTAN_STACK_ROOT="$R/opt/amastan" \
    AMASTAN_STACK_RUNTIME="$R/etc/amastan/runtime.env" AMASTAN_STACK_DOCKER="$R/bin/docker" \
    GOBLIN_PROD_DIR="$R/etc/amastan/goblin" AMASTAN_CA_FOLLOWERS_STATE_DIR="$R/run" \
    "$REPO_ROOT/tests/productization/with_disposable_marker.sh" bash "$ACTION" "$@"
}
verifies() { openssl verify -CAfile "$2" "$1" >/dev/null 2>&1; }

# 1. After an activation: Goblin re-signed under the live CA, both Goblin containers restarted,
#    HAProxy reloaded (its :8443 file changed since it started); one line in the journal.
new_box a
A=$W/a
verifies "$A/etc/amastan/goblin/tls.crt" "$A/old.crt" || fail "fixture: Goblin not on the old CA"
touch "$A/opt/amastan/certs/sidecar-8443.pem"   # re-issued in place by the activation
out=$(run_action a 2>&1) || fail "the step failed: $out"
verifies "$A/etc/amastan/goblin/tls.crt" "$A/opt/amastan/certs/ca.crt" || fail "Goblin's certificate not re-signed under the live CA"
cmp -s "$A/etc/amastan/goblin/hop-ca.crt" "$A/opt/amastan/certs/ca.crt" || fail "Goblin's trust anchor is not the live CA"
grep -qx 'RESTART cid-goblin-control' "$A/events.log" && grep -qx 'RESTART cid-goblin-proxy' "$A/events.log" ||
  fail "Goblin containers not restarted: $(cat "$A/events.log" 2>/dev/null)"
grep -qx 'RELOAD cid-haproxy' "$A/events.log" || fail "HAProxy not reloaded: $(cat "$A/events.log" 2>/dev/null)"
grep -q 'RESTART cid-haproxy' "$A/events.log" && fail "HAProxy restarted (cuts sessions); a reload is enough"
[[ $(grep -c '^amastan-ca-activated:' <<<"$out") == 1 && $(grep -vc '^$' <<<"$out") == 1 ]] || fail "not one log line: $out"
echo "PASS: after an activation: Goblin re-signed and restarted, HAProxy reloaded: $out"

# 2. Idempotent: run again, nothing to do, still one line.
: >"$A/events.log"
out=$(run_action a 2>&1) || fail "second run failed: $out"
[[ ! -s $A/events.log ]] || fail "second run restarted or reloaded again: $(cat "$A/events.log")"
[[ $(grep -vc '^$' <<<"$out") == 1 ]] || fail "second run: not one log line: $out"
echo "PASS: idempotent: $out"

# 3. Nothing from the marker or from a container's folder is run or trusted: the step takes no
#    arguments, never reads the marker, and a marker that is shell code or a link changes nothing.
new_box m
M=$W/m
printf '$(touch %s)\n`touch %s`\n' "$M/pwned1" "$M/pwned2" >"$M/opt/amastan/certs/.ca-rotate/activated"
out=$(run_action m 2>&1) || fail "the step failed with a crafted marker: $out"
[[ ! -e $M/pwned1 && ! -e $M/pwned2 ]] || fail "content of the marker was executed"
rm -f "$M/opt/amastan/certs/.ca-rotate/activated"; ln -s /etc/passwd "$M/opt/amastan/certs/.ca-rotate/activated"
run_action m >/dev/null 2>&1 || fail "the step failed with a linked marker"
set +e; out=$(run_action m 'touch /tmp/x' 2>&1); rc=$?; set -e
((rc != 0)) || fail "the step accepted an argument: $out"
echo "PASS: the step runs no input: marker content, a linked marker and arguments change nothing"

# 4. The host units: the path unit watches exactly the certificate manager's marker; the service
#    runs the fixed program, no argument, no environment file a container could write.
P="$REPO_ROOT/packaging/image/files/amastan-ca-activated.path"
S="$REPO_ROOT/packaging/image/files/amastan-ca-activated.service"
SU="$REPO_ROOT/packaging/image/files/amastan-stack.service"
[[ -f $P && -f $S ]] || fail "missing $P or $S"
[[ $(grep -E '^Path[A-Za-z]+=' "$P") == "PathChanged=/opt/amastan/certs/.ca-rotate/activated" ]] ||
  fail "path unit must watch only the marker: $(grep -E '^Path' "$P")"
grep -qx 'Unit=amastan-ca-activated.service' "$P" || fail "path unit does not start the service"
# W2-PF16: same OR form as the stack so Setup's first start can pull the watcher in; the oneshot
# still requires setup.done alone (no CA root step before Setup finishes).
grep -qx 'ConditionPathExists=|/etc/amastan/setup.done' "$P" || fail "path unit must OR setup.done: $(grep ConditionPathExists "$P")"
grep -qx 'ConditionPathExists=|/run/amastan/setup-stack-start' "$P" || fail "path unit must OR the Setup stack-start marker: $(grep ConditionPathExists "$P")"
grep -Eq '^ConditionPathExists=/etc/amastan/setup\.done$' "$P" && fail "hard setup.done condition skips the path unit until reboot"
grep -qx 'ConditionPathExists=/etc/amastan/setup.done' "$S" || fail "oneshot must still require setup.done alone"
grep -qE '^Wants=.*amastan-ca-activated\.path' "$SU" || fail "amastan-stack.service must Wants= the path unit so Setup/restart starts it"
[[ $(grep -E '^ExecStart' "$S") == "ExecStart=/usr/local/sbin/amastan-ca-activated" ]] || fail "service must run the fixed program: $(grep ExecStart "$S")"
grep -Eq '^(EnvironmentFile|Environment|ExecStartPre|ExecStartPost|ExecStop)=' "$S" && fail "service takes extra input: $(grep -E '^(Environment|Exec)' "$S")"
grep -qx 'Type=oneshot' "$S" || fail "service is not a oneshot"
inst="$REPO_ROOT/packaging/image/scripts/01-install-amastan-host.sh"
grep -q 'amastan-ca-activated" /usr/local/sbin/amastan-ca-activated' "$inst" || fail "the image does not install the step"
grep -q 'systemctl enable amastan-ca-activated.path' "$inst" || fail "the image does not enable the path unit"
echo "PASS: units: only the marker triggers it, the program is fixed; stack Wants= the path unit"

# 5. The stack start runs the same check after its compose up (a restart since then mends it too).
grep -q 'prep_ca_followers' "$REPO_ROOT/packaging/image/files/amastan-stack-up" || fail "amastan-stack-up does not check Goblin/HAProxy after up"
python3 - "$REPO_ROOT/packaging/image/files/amastan-stack-up" <<'PY' || fail "prep_ca_followers runs before the final compose up"
import sys
t = open(sys.argv[1]).read()
sys.exit(0 if t.index('up -d --no-build --pull never') < t.index('prep_ca_followers') else 1)
PY
echo "PASS: the stack start checks Goblin and HAProxy after its compose up"

# 6. The stack start re-issues :8443 when it does not verify against the live CA (not only near
#    its expiry): the certificate manager's leaf there was signed by an older CA.
new_box t
T=$W/t
openssl req -new -newkey rsa:2048 -nodes -keyout "$T/k.pem" -subj /CN=10.0.3.15 -out "$T/s.csr" 2>/dev/null
openssl x509 -req -in "$T/s.csr" -CA "$T/old.crt" -CAkey "$T/old.key" -set_serial 0x02 -days 300 -out "$T/c.pem" 2>/dev/null
cat "$T/k.pem" "$T/c.pem" >"$T/opt/amastan/certs/sidecar-8443.pem"
for f in server.crt server.key; do echo x >"$T/opt/amastan/certs/$f"; done
printf '#!/usr/bin/env bash\necho "$*" >>%q\n' "$T/compose-run.log" >"$T/bin/compose-rec"; chmod +x "$T/bin/compose-rec"
out=$(bash -c '
  set -euo pipefail
  ROOT='"$T/opt/amastan"'; SWG_DATA_IP=10.0.3.15
  COMPOSE=('"$T/bin/compose-rec"')
  log() { :; }; die() { echo "DIE $*"; exit 1; }
  source "$ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
  prep_tls' 2>&1) || true
grep -q -- "--reissue-8443" "$T/compose-run.log" 2>/dev/null ||
  fail "a :8443 leaf from another CA is not re-issued at stack start: $out $(cat "$T/compose-run.log" 2>/dev/null)"
echo "PASS: the stack start re-issues a :8443 leaf that does not verify against the live CA"

echo "OK: amastan-ca-activated tests"

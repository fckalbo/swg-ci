#!/usr/bin/env bash
# F-083 (W1-G): amastan-stack-up must not report the whole start as failed only because Envoy
# refused to start. It says "web proxy down", names the Envoy service and quotes its log line,
# and exits 0 (amastan-stack.service active: the appliance is up, the Admin UI health page shows
# Envoy / edge_ready down). Anything else that is down is still a failed start (exit 1).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# W9-1 TEST-OVERRIDES: AMASTAN_MGMT_EGRESS_DIR / AMASTAN_HOST_FIREWALL_SCRIPT are test-gated
# (amastan-test-env-vars.list), honoured only under the disposable-VM marker: the test runs under it.
if [[ ${SWG_TEST_MARKER_INNER:-0} != 1 ]]; then
  exec env SWG_TEST_MARKER_INNER=1 "$REPO_ROOT/tests/productization/with_disposable_marker.sh" bash "${BASH_SOURCE[0]}" "$@"
fi
STACK_SRC="$REPO_ROOT/packaging/image/files/amastan-stack-up"
LIB_SRC="$REPO_ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

bash -n "$STACK_SRC"
bash -n "$LIB_SRC"

mkdir -p "$T/bin" "$T/opt/amastan" "$T/etc/amastan" "$T/state"
# W2-L: stack-up reads the SSO switch with the shared reader the image ships beside it.
mkdir -p "$T/opt/amastan/scripts/appliance"
cp "$REPO_ROOT/scripts/appliance/lib-sso-enabled.sh" "$T/opt/amastan/scripts/appliance/"
# The test-env helper the stack start reads the marker with (W9-1 TEST-OVERRIDES).
mkdir -p "$T/opt/amastan/scripts/productization"
cp "$REPO_ROOT/scripts/productization/amastan-test-env.sh" "$T/opt/amastan/scripts/productization/"

# The real library, with only the preparation itself stubbed (no TLS, Mongo, sidecar staging):
# what is under test is the report of the final `compose up -d`.
cat >"$T/prepare-lib.sh" <<EOF
source "$LIB_SRC"
amastan_stack_prepare() { :; }
EOF

# Fake docker: `compose up` exits \$S/up_rc; `compose ps -a --format ...` prints \$S/ps
# (service|state|health|exitcode); `compose ps -a -q <svc>` prints cid-<svc>; `logs` prints
# \$S/<cid>.log; `exec <cid> ...` (the HAProxy listener probe) exits \$S/exec_rc (default 0).
cat >"$T/bin/docker" <<'EOF'
#!/usr/bin/env bash
S="${FAKE_STATE:?}"
echo "$*" >>"$S/calls.log"
case "$1" in
  compose)
    shift
    while [[ $# -gt 0 ]]; do
      case "$1" in
        up) exit "$(cat "$S/up_rc")" ;;
        config) printf '{"name":"amastan-community","services":{"ai-guard":{}}}'; exit 0 ;;
        ps)
          shift
          q="" ; svc=""
          while [[ $# -gt 0 ]]; do
            case "$1" in
              -q) q=1 ;;
              -a) ;;
              --format) shift ;;
              *) svc=$1 ;;
            esac
            shift
          done
          if [[ -n $q ]]; then echo "cid-$svc"; else cat "$S/ps"; fi
          exit 0 ;;
      esac
      shift
    done
    exit 2 ;;
  logs)
    shift
    while [[ $# -gt 1 ]]; do shift; done
    cat "$S/$1.log" 2>/dev/null
    exit 0 ;;
  exec) exit "$(cat "$S/exec_rc" 2>/dev/null || echo 0)" ;;
esac
exit 0
EOF
chmod +x "$T/bin/docker"

cat >"$T/etc/amastan/runtime.env" <<EOF
SWG_COMPOSE_CMD="$T/bin/docker compose -p amastan-community -f docker-compose.yml --profile appliance"
EOF

# W9-1e: every start makes the egress directory and runs the host firewall's verify (design
# w9-1-siem-tls item 5); keep both inside the test tree (no /run, no real firewall: egress off).
run() {
  FAKE_STATE="$T/state" \
  AMASTAN_MGMT_EGRESS_DIR="$T/run/amastan/egress" \
  AMASTAN_HOST_FIREWALL_SCRIPT="$T/no-host-firewall" \
  AMASTAN_STACK_ROOT="$T/opt/amastan" \
  AMASTAN_STACK_RUNTIME="$T/etc/amastan/runtime.env" \
  AMASTAN_STACK_MANIFEST="$T/none.json" \
  AMASTAN_STACK_DOCKER="$T/bin/docker" \
  AMASTAN_STACK_PREPARE_LIB="$T/prepare-lib.sh" \
  AMASTAN_STACK_ENVOY_WAIT_SECONDS="${WAIT:-2}" \
  AMASTAN_STACK_POLL_SECONDS=1 \
  AMASTAN_STACK_WAIT_PROGRESS_SECONDS="${PROGRESS:-30}" \
  bash "$STACK_SRC" 2>&1
}

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
REFUSAL='ERROR: refusing to start Envoy: no usable DNS resolver in /etc/resolv.conf'

# 1. Envoy refused (W1-A) on the shipped path: compose up returns 0 (nothing waits on Envoy any
#    more). Proxy down, start not failed.
echo 0 >"$T/state/up_rc"
cat >"$T/state/ps" <<'EOF'
haproxy|running||0
sidecar-a|running|healthy|0
mongo-rs-0|running|healthy|0
envoy-a|restarting||1
EOF
printf '[info] starting\n%s\n' "$REFUSAL" >"$T/state/cid-envoy-a.log"
: >"$T/state/calls.log"
out=$(run) || fail "envoy-only failure made the start fail: $out"
[[ $out == *"WEB PROXY DOWN"* ]] || fail "no proxy-down line: $out"
[[ $out == *"envoy-a is restarting"* ]] || fail "envoy service/state not named: $out"
[[ $out == *"$REFUSAL"* ]] || fail "envoy log line not quoted: $out"
[[ $out == *"HAProxy is up and keeps :8443"* ]] || fail "device control plane not stated: $out"
[[ $out == *"enrolment :8010 is served by sidecar-a"* ]] || fail "enrolment owner not stated: $out"
grep -qE 'exec cid-haproxy .*8443' "$T/state/calls.log" || fail "HAProxy :8443 listener not probed: $(paste -sd'|' "$T/state/calls.log")"
[[ $out == *"result: proxy-down"* ]] || fail "no proxy-down result line: $out"
[[ $out != *"compose up failed"* ]] || fail "reported as a failed start: $out"
# Never claim HAProxy serves :8010 (it does not: sidecar-a publishes it).
if grep -E 'HAProxy[^.;]*:8010' <<<"$out"; then fail "claims HAProxy serves :8010: $out"; fi
# P4: the Envoy wait says it is waiting and how long it waited.
[[ $out == *"waiting up to 2s for Envoy to be healthy"* ]] || fail "no wait start line: $out"
grep -qE 'stopped waiting for Envoy after [0-9]+s|Envoy not healthy after [0-9]+s' <<<"$out" || fail "final wait line does not state the time: $out"
echo "PASS: Envoy refused -> web proxy down, start succeeds, Envoy log line quoted"

# 1b. Same with compose up failing only on Envoy (HA lab prometheus_ha waits on Envoy).
echo 1 >"$T/state/up_rc"
out=$(run) || fail "envoy-only failure with up_rc=1 made the start fail: $out"
[[ $out == *"result: proxy-down"* ]] || fail "no proxy-down result (up_rc=1): $out"
echo "PASS: Envoy refused, compose up non-zero -> web proxy down"
echo 0 >"$T/state/up_rc"

# 2. compose up succeeded but Envoy never became healthy: same report.
echo 0 >"$T/state/up_rc"
cat >"$T/state/ps" <<'EOF'
haproxy|running||0
sidecar-a|running|healthy|0
envoy-a|running|unhealthy|0
EOF
printf 'some line\n[critical][main] error initializing config\n' >"$T/state/cid-envoy-a.log"
out=$(run) || fail "unhealthy Envoy after a good up made the start fail: $out"
[[ $out == *"WEB PROXY DOWN"* && $out == *"envoy-a is running (unhealthy)"* ]] || fail "unhealthy envoy not reported: $out"
[[ $out == *"[critical][main] error initializing config"* ]] || fail "critical line not quoted: $out"
echo "PASS: Envoy unhealthy after up -> web proxy down"

# 3. HA layout, envoy-b down and envoy-a up: still proxying, but say envoy-b is down.
cat >"$T/state/ps" <<'EOF'
haproxy|running||0
envoy-a|running|healthy|0
envoy-b|exited||1
EOF
printf '%s\n' "$REFUSAL" >"$T/state/cid-envoy-b.log"
out=$(run) || fail "envoy-b down made the start fail: $out"
[[ $out == *"envoy-b is exited"* ]] || fail "envoy-b not reported: $out"
[[ $out != *"WEB PROXY DOWN"* ]] || fail "one healthy Envoy left is not proxy down: $out"
echo "PASS: one of two Envoys down -> warning, proxy still up"

# 4. Everything healthy: no proxy-down line.
cat >"$T/state/ps" <<'EOF'
haproxy|running||0
sidecar-a|running|healthy|0
envoy-a|running|healthy|0
EOF
out=$(run) || fail "healthy start failed: $out"
[[ $out != *"WEB PROXY DOWN"* && $out != *"envoy-a is"* ]] || fail "healthy start reported a problem: $out"
echo "PASS: healthy start says nothing about the proxy"

# 5. Another service down as well: the start fails, and says which.
echo 1 >"$T/state/up_rc"
cat >"$T/state/ps" <<'EOF'
haproxy|running||0
sidecar-a|running|unhealthy|0
envoy-a|restarting||1
EOF
if out=$(run); then fail "sidecar-a down must fail the start: $out"; fi
[[ $out == *"compose up failed"* && $out == *"sidecar-a"* ]] || fail "failed start does not name sidecar-a: $out"
echo "PASS: another service down -> failed start naming it"

# 6. HAProxy itself down: the device control plane is gone, so the start fails.
cat >"$T/state/ps" <<'EOF'
haproxy|exited||1
sidecar-a|running|healthy|0
envoy-a|restarting||1
EOF
if out=$(run); then fail "haproxy down must fail the start: $out"; fi
[[ $out == *"haproxy"* ]] || fail "failed start does not name haproxy: $out"
echo "PASS: haproxy down -> failed start"

# 7. compose up failed and nothing is visibly down: still a failed start (never a silent pass).
cat >"$T/state/ps" <<'EOF'
haproxy|running||0
envoy-a|running|healthy|0
EOF
if out=$(run); then fail "a failed compose up with no culprit must still fail: $out"; fi
[[ $out == *"compose up failed"* ]] || fail "unexpected message: $out"
echo "PASS: failed compose up with no culprit still fails"

# 8. Review P2-1: compose up returns 0 (nothing waits on HAProxy) while HAProxy crash-loops.
#    The device control plane is gone: the start must fail and name haproxy.
echo 0 >"$T/state/up_rc"
cat >"$T/state/ps" <<'EOF'
haproxy|restarting||1
sidecar-a|running|healthy|0
envoy-a|restarting||1
EOF
if out=$(run); then fail "up_rc=0 with HAProxy restarting must fail the start: $out"; fi
[[ $out == *"haproxy is restarting"* ]] || fail "does not name haproxy: $out"
[[ $out != *"result: proxy-down"* && $out != *"HAProxy is up"* ]] || fail "claims HAProxy is up: $out"
echo "PASS: up_rc=0, HAProxy restarting -> failed start"

# 9. HAProxy missing from the stack, Envoy fine: failed start.
cat >"$T/state/ps" <<'EOF'
sidecar-a|running|healthy|0
envoy-a|running|healthy|0
EOF
if out=$(run); then fail "no haproxy container must fail the start: $out"; fi
[[ $out == *"haproxy"* ]] || fail "missing haproxy not named: $out"
echo "PASS: up_rc=0, no HAProxy container -> failed start"

# 10. HAProxy unhealthy: failed start.
cat >"$T/state/ps" <<'EOF'
haproxy|running|unhealthy|0
envoy-a|running|healthy|0
EOF
if out=$(run); then fail "unhealthy haproxy must fail the start: $out"; fi
[[ $out == *"haproxy is running (unhealthy)"* ]] || fail "unhealthy haproxy not named: $out"
echo "PASS: up_rc=0, HAProxy unhealthy -> failed start"

# 11. HAProxy running but not listening on :8443 (probe fails): failed start, never proxy-down.
cat >"$T/state/ps" <<'EOF'
haproxy|running|healthy|0
envoy-a|restarting||1
EOF
echo 1 >"$T/state/exec_rc"
if out=$(run); then fail "haproxy not listening on :8443 must fail the start: $out"; fi
[[ $out == *"haproxy"*":8443"* && $out != *"result: proxy-down"* ]] || fail "listener failure not reported: $out"
rm -f "$T/state/exec_rc"
echo "PASS: HAProxy not serving :8443 -> failed start"

# 12. P4: a long wait says so at least every progress interval.
cat >"$T/state/ps" <<'EOF'
haproxy|running|healthy|0
envoy-a|running|starting|0
EOF
out=$(PROGRESS=1 WAIT=3 run) || fail "starting envoy made the start fail: $out"
[[ $out == *"still waiting for Envoy"* ]] || fail "no progress line during the wait: $out"
grep -qE 'Envoy not healthy after [0-9]+s' <<<"$out" || fail "final line does not state the wait: $out"
echo "PASS: Envoy wait reports start, progress and duration"

echo "OK: amastan-stack-up proxy-down reporting"

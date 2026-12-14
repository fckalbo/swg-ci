#!/usr/bin/env bash
# Local stub tests for test_ai_guard_image.sh: read_original_modules, the remote stack helper
# (runtime.env backup, computed module keys, restore), the exit trap, the transport, and the API
# headers and the step-3b doctor-row poll (R47e). Contacts no VM.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FAILS=0
check() { # check NAME SCENARIO WANT_RC WANT_OUT
  local name=$1 scen=$2 want_rc=$3 want=$4 out rc
  out=$(
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1 SCEN="$scen"
    # shellcheck source=/dev/null
    set --
    source "$HERE/test_ai_guard_image.sh"
    vm() { # stub: $1 is the remote command string
      case $SCEN in
        sudo_fails) [[ $1 == "sudo -n true" ]] && return 1; return 0 ;;
        sed_fails) [[ $1 == "sudo -n true" ]] && return 0; return 1 ;;
        absent) [[ $1 == "sudo -n true" ]] && return 0; return 0 ;;
        crlf) [[ $1 == "sudo -n true" ]] && return 0; printf '"dlp,mail"\r\n'; return 0 ;;
        bad) [[ $1 == "sudo -n true" ]] && return 0; printf 'dlp;rm -rf\n'; return 0 ;;
        plain) [[ $1 == "sudo -n true" ]] && return 0; printf 'other=1\nrow\nx\ndlp,ai_guard,mail\n'; return 0 ;;
      esac
    }
    ORIG_MODULES=untouched
    read_original_modules && printf 'ORIG=[%s]\n' "$ORIG_MODULES"
  )
  rc=$?
  if [[ $rc -eq $want_rc && $out == *"$want"* ]]; then printf 'ok   %s (rc=%d) %s\n' "$name" "$rc" "$out"
  else printf 'FAIL %s (rc=%d) %s\n' "$name" "$rc" "$out"; FAILS=$((FAILS+1)); fi
}
check "sudo fails stops"      sudo_fails 2 "cannot read original modules"
check "sed fails stops"       sed_fails  2 "cannot read original modules"
check "file absent => empty"  absent     0 "ORIG=[]"
check "quoted CRLF value"     crlf       0 "ORIG=[dlp,mail]"
check "bad character stops"   bad        2 "unexpected characters"
check "last line wins"        plain      0 "ORIG=[dlp,ai_guard,mail]"

# ---- the remote stack helper (R38), run locally against a fake /etc/amastan, fake systemctl and
# docker, and the real repo's lib-community-compose.sh for the computed values. Contacts no VM.
ROOT=$(cd "$HERE/../../.." && pwd)
T=$(mktemp -d "${TMPDIR:-/var/tmp}/aigimg-selftest.XXXXXX")
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/etc" "$T/gen" "$T/bin"
ENVF="$T/etc/runtime.env"
# Fixture values only (no secrets); the helper never prints them.
printf "%s\n" "ADMIN_UI_SCHEME='http'" "ENVIRONMENT='production'" \
  "SWG_COMPOSE_CMD='docker compose -p amastan-community -f docker-compose.yml'" \
  "SWG_LICENSE_KEY_FILE='/etc/amastan/license.key'" "ZZ_LAST='a b'" >"$ENVF"
chmod 0600 "$ENVF"
cp "$ENVF" "$T/original"
cat >"$T/bin/systemctl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SELFTEST_LOG"
exit 0
SH
cat >"$T/bin/docker" <<'SH'
#!/usr/bin/env bash
[[ $1 == ps ]] && printf 'Up 1 minute (healthy)\nExited (0) 1 minute ago\n'
exit 0
SH
chmod +x "$T/bin/systemctl" "$T/bin/docker"
export SELFTEST_LOG="$T/systemctl.log"
BK="$ENVF.ai-guard-test.1.2"
helper() { # helper MODE CSV: the same script the VM runs, here with local paths
  local mode=$1 csv=$2
  (
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    AMASTAN_TEST_RUNTIME_ENV="$ENVF" AMASTAN_TEST_GENERATED_DIR="$T/gen" AMASTAN_TEST_SYSTEMCTL="$T/bin/systemctl" \
      AMASTAN_TEST_DOCKER="$T/bin/docker" AMASTAN_TEST_WAIT_S=5 \
      bash -s -- "$mode" "$csv" "$ROOT" "$BK" <<<"$REMOTE_STACK"
  ) 2>&1
}
val() { sed -n "s/^$1=//p" "$ENVF"; }
expect() { # expect NAME CONDITION...
  local name=$1; shift
  if "$@"; then printf 'ok   %s\n' "$name"
  else
    printf 'FAIL %s\n' "$name"; FAILS=$((FAILS+1))
    [[ -z ${SELFTEST_VERBOSE:-} ]] || printf '  ---- last argument:\n%s\n' "${*: -1}" | head -40
  fi
}
gen_files() { : >"$T/gen/envoy-standard.yaml"; : >"$T/gen/wasm_plugin_config.json"; : >"$T/gen/keep.txt"; }
# R52: the helper no longer deletes the generated Envoy files; the product's freshness check must
# re-render on the module change by itself.
gen_kept() { [[ -e $T/gen/envoy-standard.yaml && -e $T/gen/wasm_plugin_config.json && -e $T/gen/keep.txt ]]; }

gen_files
out=$(helper switch "core,ai_guard"); rc=$?
expect "switch on: exit 0" test "$rc" -eq 0
expect "switch on: backup is byte-for-byte, root-only" bash -c 'cmp -s "$1" "$2" && [[ $(stat -c %a "$2") == 600 ]]' _ "$T/original" "$BK"
expect "switch on: compose command has the overlay and profile (computed by the product lib)" \
  bash -c '[[ $1 == "'"'"'docker compose -p amastan-community "* && $1 == *" -f compose/community/appliance-ai-guard.yml"* && $1 == *" --profile mod-ai-guard"* ]]' _ "$(val SWG_COMPOSE_CMD)"
expect "switch on: SWG_MODULES_ENABLED from the resolver" test "$(val SWG_MODULES_ENABLED)" = "'ai_guard,core'"
expect "switch on: AMASTAN_COMMUNITY_MODULES recorded" test "$(val AMASTAN_COMMUNITY_MODULES)" = "'core,ai_guard'"
expect "switch on: other keys untouched" bash -c 'grep -qx "ZZ_LAST='"'"'a b'"'"'" "$1" && grep -qx "ENVIRONMENT='"'"'production'"'"'" "$1" && [[ $(grep -c "^SWG_COMPOSE_CMD=" "$1") == 1 ]]' _ "$ENVF"
expect "switch on: runtime.env keeps mode 600" test "$(stat -c %a "$ENVF")" = 600
expect "switch on: generated Envoy files kept (R52)" gen_kept
expect "switch helper never removes the generated Envoy files" \
  bash -c '[[ $1 != *envoy-standard.yaml* && $1 != *wasm_plugin_config.json* ]]' _ "$(AMASTAN_IMAGE_TEST_SOURCE_ONLY=1 bash -c 'f=$1; set --; source "$f"; printf %s "$REMOTE_STACK"' _ "$HERE/test_ai_guard_image.sh")"
expect "the REMOTE_STACK text was read for that check" \
  bash -c '[[ $1 == *restart_and_wait* ]]' _ "$(AMASTAN_IMAGE_TEST_SOURCE_ONLY=1 bash -c 'f=$1; set --; source "$f"; printf %s "$REMOTE_STACK"' _ "$HERE/test_ai_guard_image.sh")"
expect "switch on: restarted amastan-stack" grep -qx "restart amastan-stack" "$SELFTEST_LOG"
expect "switch on: prints no runtime.env value" bash -c '[[ $1 != *production* && $1 != *license.key* && $1 != *"a b"* ]]' _ "$out"

gen_files
out=$(helper switch ""); rc=$?
expect "switch off (no override): exit 0" test "$rc" -eq 0
expect "switch off: backup still the original" cmp -s "$T/original" "$BK"
expect "switch off: no guard overlay, override keys removed" bash -c '[[ $1 != *appliance-ai-guard.yml* && $1 != *mod-ai-guard* ]] && ! grep -qE "^(SWG_MODULES_ENABLED|AMASTAN_COMMUNITY_MODULES)=" "$2"' _ "$(val SWG_COMPOSE_CMD)" "$ENVF"

cp "$ENVF" "$T/before-bad"
out=$(helper switch "core,nope"); rc=$?
expect "unknown module stops before any change" bash -c '[[ $1 -ne 0 ]] && cmp -s "$2" "$3"' _ "$rc" "$T/before-bad" "$ENVF"
out=$(helper switch "core;rm"); rc=$?
expect "bad module list stops" test "$rc" -ne 0

gen_files; : >"$SELFTEST_LOG"
out=$(helper restore ""); rc=$?
expect "restore: exit 0" test "$rc" -eq 0
expect "restore: runtime.env byte-for-byte the original, mode 600" bash -c 'cmp -s "$1" "$2" && [[ $(stat -c %a "$2") == 600 ]]' _ "$T/original" "$ENVF"
expect "restore: backup removed" test ! -e "$BK"
expect "restore: generated files kept, stack restarted" bash -c '[[ -e $1/envoy-standard.yaml && -e $1/wasm_plugin_config.json ]] && grep -qx "restart amastan-stack" "$2"' _ "$T/gen" "$SELFTEST_LOG"
out=$(helper restore ""); rc=$?
expect "restore without a backup fails" bash -c '[[ $1 -ne 0 && $2 == *"no backup"* ]]' _ "$rc" "$out"

# The exit trap reports the restore result (remote_stack stubbed).
trap_case() { # trap_case RC WANT
  local got stub_rc=$1 want=$2
  got=$(
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    remote_stack() { return "$stub_rc"; }
    vm() { return 0; }
    STACK_CHANGED=1 GUARD_STOPPED=0 LEAVE_ON=0
    (exit 0); cleanup
  )
  expect "exit trap: $want" bash -c '[[ $1 == *"$2"* ]]' _ "$got" "$want"
}
trap_case 0 "restore ok"
trap_case 3 "restore failed (exit 3)"

# ---- R43: the base list when the original is empty (stubbed resolver), and orphan removal.
base_case() { # base_case NAME ORIG RESOLVER(ok|fail) WANT_RC WANT...: prints the computed lists
  local name=$1 orig=$2 res=$3 want_rc=$4 want=$5 out rc
  out=$(
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    RES=$res
    vm() { # stub: only the resolver call is expected
      [[ $1 == *resolve_modules.py* ]] || return 1
      [[ $RES == ok ]] || return 1
      printf '{"enabled_ids": ["mail","ai-edge","casb","dlp","filescan","rbi"], "enabled": {}}'
    }
    ORIG_MODULES=$orig
    CHANGED=no
    compute_base_modules && {
      printf 'BASE=[%s] ON=[%s] OFF=[%s] RESTORE=[%s]\n' "$BASE_MODULES" \
        "$(csv_with "$BASE_MODULES" ai_guard)" "$(csv_without "$BASE_MODULES" ai_guard)" "$ORIG_MODULES"
    }
  )
  rc=$?
  if [[ $rc -eq $want_rc && $out == *"$want"* ]]; then printf 'ok   %s (rc=%d)\n' "$name" "$rc"
  else printf 'FAIL %s (rc=%d) %s\n' "$name" "$rc" "$out"; FAILS=$((FAILS+1)); fi
}
D="mail,ai-edge,casb,dlp,filescan,rbi"
base_case "empty original: base is the resolver output; on = base + ai_guard; off = base; restore empty" "" ok 0 \
  "BASE=[$D] ON=[$D,ai_guard] OFF=[$D] RESTORE=[]"
base_case "empty original: base printed once" "" ok 0 "base = pack defaults resolved on the VM: $D"
base_case "non-empty original is the base (resolver not used)" "dlp,mail" fail 0 \
  "BASE=[dlp,mail] ON=[dlp,mail,ai_guard] OFF=[dlp,mail] RESTORE=[dlp,mail]"
base_case "none stays explicitly none" "none" fail 0 "BASE=[none] ON=[ai_guard] OFF=[] RESTORE=[none]"
base_case "resolver failure stops before any change" "" fail 2 "cannot resolve the pack default modules"

orphan_case() { # orphan_case NAME ORIG_PS_OUTPUT WANT_RM(yes|no)
  local name=$1 ps_out=$2 want=$3 log
  log=$(
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    PSOUT=$ps_out RMLOG=$T/rm.log
    : >"$RMLOG"
    vm() {
      case $1 in
        *"docker rm -f"*) printf 'RM[%s]\n' "$1" >>"$RMLOG" ;;
        *"docker ps -a"*) printf '%s' "$PSOUT" ;;
      esac
      return 0
    }
    detect_original_guard
    PSOUT="swg-community-ai-guard-1"      # after the test: the container the stack gave it exists
    GUARD=""
    STACK_CHANGED=1 GUARD_STOPPED=0 LEAVE_ON=0
    remote_stack() { return 0; }
    (exit 0); cleanup
  )
  rmlog=$(cat "$T/rm.log")
  if [[ $want == yes && $rmlog == "RM[docker rm -f 'swg-community-ai-guard-1']" ]] || [[ $want == no && -z $rmlog ]]; then
    printf 'ok   %s\n' "$name"
  else printf 'FAIL %s: %s\n' "$name" "$log"; FAILS=$((FAILS+1)); fi
}
orphan_case "orphan guard removed (exact name) when the original had none" "" yes
orphan_case "no removal when the original had a guard" "swg-community-ai-guard-1" no

# ---- transport: --exec-cmd replaces ssh for every VM command (stdin and exit status kept), the
# side-load goes through the same path, ssh stays the default, --proxy overrides the step-5 proxy.
cat >"$T/bin/fakeexec" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$EXEC_LOG.args"
cat >"$EXEC_LOG.in"
printf 'OUT\n'
exit 7
SH
cat >"$T/bin/ssh" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$EXEC_LOG.ssh"
cat >/dev/null
exit 0
SH
chmod +x "$T/bin/fakeexec" "$T/bin/ssh"
export EXEC_LOG="$T/exec"
transport() { # transport ARGS...: source the script with ARGS (fake ssh first on PATH), then run "$CALL"
  (
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1 PATH="$T/bin:$PATH"
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh" "$@"
    eval "$CALL"
  ) 2>&1
}
rm -f "$EXEC_LOG".*
CALL='vm "docker ps -a" <<<"payload" && echo "rc=0" || echo "rc=$?"'  # the script sets -e
out=$(transport --exec-cmd "$T/bin/fakeexec word1")
expect "exec transport: command output and exit status kept" bash -c '[[ $1 == *OUT* && $1 == *rc=7* ]]' _ "$out"
expect "exec transport: CMD words, then the command words" bash -c '[[ $(cat "$1") == $'"'"'word1\ndocker ps -a'"'"' ]]' _ "$EXEC_LOG.args"
expect "exec transport: stdin passed through" bash -c '[[ $(cat "$1") == payload ]]' _ "$EXEC_LOG.in"
expect "exec transport: ssh never called" test ! -e "$EXEC_LOG.ssh"
head -c 70000 /dev/urandom >"$T/guard.tar"
rm -f "$EXEC_LOG".*
CALL='GUARD_TAR=$T/guard.tar; side_load_guard && echo "rc=0" || echo "rc=$?"'
out=$(T=$T transport --exec-cmd "$T/bin/fakeexec")
expect "side-load: docker load through the exec transport, tar bytes on stdin" \
  bash -c '[[ $(cat "$1") == "docker load" ]] && cmp -s "$2" "$3" && [[ ! -e $4 ]]' _ "$EXEC_LOG.args" "$T/guard.tar" "$EXEC_LOG.in" "$EXEC_LOG.ssh"
rm -f "$EXEC_LOG".*
CALL='vm "true" </dev/null && echo "rc=0" || echo "rc=$?"'
out=$(transport --ssh-target tester@192.0.2.10)
expect "default transport is ssh to the target" bash -c '[[ $(tail -n 2 "$1") == $'"'"'tester@192.0.2.10\ntrue'"'"' ]] && grep -qx BatchMode=yes "$1"' _ "$EXEC_LOG.ssh"
out=$(bash "$HERE/test_ai_guard_image.sh" --exec-cmd "$T/bin/fakeexec" --proxy http://127.0.0.1:28080 \
  --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 --original-modules dlp --dry-run 2>&1)
expect "dry-run names the exec transport and the proxy" \
  bash -c '[[ $1 == *"transport: exec $2"* && $1 == *"proxy (steps 5, 7b): http://127.0.0.1:28080"* ]]' _ "$out" "$T/bin/fakeexec"
out=$(bash "$HERE/test_ai_guard_image.sh" --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 --dry-run 2>&1)
expect "dry-run default proxy is http://<data-addr>:80 over ssh" \
  bash -c '[[ $1 == *"transport: ssh"* && $1 == *"proxy (steps 5, 7b): http://10.0.3.15:80"* ]]' _ "$out"
out=$(bash "$HERE/test_ai_guard_image.sh" --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 </dev/null 2>&1); rc=$?
expect "no ssh target and no exec command stops" bash -c '[[ $1 -eq 2 && $2 == *"--ssh-target is required (or --exec-cmd)"* ]]' _ "$rc" "$out"
out=$(bash "$HERE/test_ai_guard_image.sh" --exec-cmd "$T/bin/fakeexec" --proxy 'http://x:80;rm' \
  --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 </dev/null 2>&1); rc=$?
expect "bad --proxy stops before contacting the VM" bash -c '[[ $1 -eq 2 && $2 == *"--proxy: want"* && ! -e $3 ]]' _ "$rc" "$out" "$EXEC_LOG.args"
# ---- R47e: step 8a sends the internal token as X-SWG-Internal-Token (what ai_pack/internal_routes.py
# reads), the admin API keeps Authorization: Bearer; step 3b polls the doctor rows every 5 s for up
# to 120 s. vm() and sleep stubbed: no VM, no waiting.
printf 'fixture-internal-token\n' >"$T/int.tok"
printf 'fixture-admin-token\n' >"$T/admin.tok"
api_case() { # api_case FUNC TOKEN_FILE PATH: prints the header line the VM's curl got on stdin, and the curl words
  local fn=$1 tf=$2 path=$3
  rm -f "$T/api.in" "$T/api.cmd"
  (
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    vm() { cat >"$T/api.in"; printf '%s\n' "$1" >"$T/api.cmd"; printf '{"detail":"x"}\n409'; }
    "$fn" "$tf" GET "$path" >/dev/null
  )
  printf '%s|%s' "$(cat "$T/api.in")" "$(cat "$T/api.cmd")"
}
got=$(api_case vm_internal_api "$T/int.tok" /internal/ai-guard/policy)
expect "8a: internal API sends X-SWG-Internal-Token on stdin, not Authorization, never in argv" \
  bash -c 'h=${1%%|*} c=${1#*|}; [[ $h == "X-SWG-Internal-Token: fixture-internal-token" && $c == *"-H @-"* && $c == *"/internal/ai-guard/policy"* && $c != *fixture-internal-token* && $c != *Authorization* ]]' _ "$got"
got=$(api_case vm_api "$T/admin.tok" /api/v1/honesty/status)
expect "admin API still sends Authorization: Bearer on stdin" \
  bash -c 'h=${1%%|*} c=${1#*|}; [[ $h == "Authorization: Bearer fixture-admin-token" && $c == *"/api/v1/honesty/status"* && $c != *fixture-admin-token* ]]' _ "$got"
lite_out=$(
  exec 2>&1
  export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
  set --
  # shellcheck source=/dev/null
  source "$HERE/test_ai_guard_image.sh"
  vm() { # the Lite sidecar: 409 module_off only with the internal-token header, 401 otherwise
    local hdr; hdr=$(cat)
    case $1 in
      *"/internal/ai-guard/policy"*)
        if [[ $hdr == "X-SWG-Internal-Token: fixture-internal-token" ]]; then
          printf '{"detail":{"code":"module_off","module":"ai_guard","state":"off"}}\n409'
        else printf '{"detail":"invalid internal token"}\n401'; fi ;;
      *) return 1 ;;
    esac
  }
  INT_TOK=$T/int.tok
  lite_policy_check
)
expect "8a: Lite policy check passes against a sidecar that reads X-SWG-Internal-Token" \
  bash -c '[[ $1 == "ok   8a Lite: /internal/ai-guard/policy returns 409 module_off"* ]]' _ "$lite_out"
rows_case() { # rows_case STATUS...: the doctor answers these (health/isolation pairs as "h,i"), then the last one forever
  printf '%s\n' "$@" >"$T/rows.seq"; : >"$T/rows.n"; : >"$T/sleeps"
  (
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    vm() {
      cat >/dev/null
      local n line
      echo x >>"$T/rows.n"; n=$(wc -l <"$T/rows.n")
      line=$(sed -n "${n}p" "$T/rows.seq"); [[ -n $line ]] || line=$(tail -n 1 "$T/rows.seq")
      printf '{"sensors":[{"id":"ai_guard_health","status":"%s"},{"id":"ai_guard_isolation","status":"%s"}]}\n200' "${line%,*}" "${line#*,}"
    }
    sleep() { printf '%s\n' "$1" >>"$T/sleeps"; }
    if rows=$(wait_guard_rows "$T/admin.tok"); then rc=0; else rc=1; fi
    printf 'rc=%s rows=[%s] polls=%s sleeps=%s' "$rc" "$rows" "$(wc -l <"$T/rows.n")" "$(paste -sd, "$T/sleeps")"
  )
}
got=$(rows_case down,unknown down,unknown ok,ok)
expect "3b: rows down twice, then ok: passes on the third poll, 5 s apart" test "$got" = "rc=0 rows=[ok ok] polls=3 sleeps=5,5"
got=$(rows_case ok,ok)
expect "3b: rows ok at once: one poll, no wait" test "$got" = "rc=0 rows=[ok ok] polls=1 sleeps="
got=$(rows_case down,unknown)
expect "3b: rows never ok: fails after 120 s (25 polls, 24 waits of 5 s), last rows reported" \
  test "$got" = "rc=1 rows=[down unknown] polls=25 sleeps=$(printf '5%.0s,' {1..24} | sed 's/,$//')"
# ---- R52: the toggle checks. REMOTE_PROBE (run here with a fake docker and generated dir) prints
# only words, never the classify JWT; check_switched turns them into ok/FAIL; step 9 restores the
# product way and checks the module-off side before the test removes anything itself.
mkdir -p "$T/pgen"
cat >"$T/bin/docker-probe" <<'SH'
#!/usr/bin/env bash
case "$1 $*" in
  *"label=com.docker.compose.service=envoy-a"*) [[ $* == *"label=com.docker.compose.project=amastan-community"* ]] && echo 0123456789abcdef0123456789abcdef ;;
  *"label=com.docker.compose.service=ai-guard"*) [[ $* == *"label=com.docker.compose.project=amastan-community"* ]] && cat "$PROBE_GUARDS" 2>/dev/null ;;
  "inspect "*) echo 2026-11-27T20:40:17.123456789Z ;;
  "network "*) cat "$PROBE_NETS" 2>/dev/null ;;
  "volume "*) cat "$PROBE_VOLS" 2>/dev/null ;;
esac
exit 0
SH
chmod +x "$T/bin/docker-probe"
probe() { # probe MODE: REMOTE_PROBE as the VM runs it, here with local stand-ins
  (
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    AMASTAN_TEST_DOCKER="$T/bin/docker-probe" AMASTAN_TEST_GENERATED_DIR="$T/pgen" PROBE_GUARDS="$T/guards" PROBE_NETS="$T/nets" PROBE_VOLS="$T/vols" \
      bash -s -- "$MODE" "$ROOT" amastan-community <<<"$REMOTE_PROBE"
  ) 2>&1
}
printf '{"classify_jwt":"eyJSECRET.x.y","ai_guard":{"enabled":true,"workers":2,"apps":[]}}' >"$T/pgen/wasm_plugin_config.json"
got=$(MODE=rendered-guard probe)
expect "probe: rendered ai_guard on prints only 'true' (no JWT)" test "$got" = true
printf '{"classify_jwt":"eyJSECRET.x.y","ai_guard":{"enabled":false}}' >"$T/pgen/wasm_plugin_config.json"
expect "probe: rendered ai_guard off prints 'false'" test "$(MODE=rendered-guard probe)" = false
printf '{"classify_jwt":"eyJSECRET.x.y"}' >"$T/pgen/wasm_plugin_config.json"
expect "probe: no ai_guard key prints 'false'" test "$(MODE=rendered-guard probe)" = false
rm -f "$T/pgen/wasm_plugin_config.json"
expect "probe: no rendered file prints 'missing'" test "$(MODE=rendered-guard probe)" = missing
expect "probe: envoy-a of the project: id and created epoch" \
  test "$(MODE=envoy probe)" = "0123456789abcdef0123456789abcdef $(date -u -d 2026-11-27T20:40:17Z +%s)"
: >"$T/guards"
expect "probe: no ai-guard container prints nothing" test -z "$(MODE=guards probe)"
printf 'amastan-community-ai-guard-1\n' >"$T/guards"
expect "probe: ai-guard containers of the project listed" test "$(MODE=guards probe)" = amastan-community-ai-guard-1
printf 'bridge\namastan-community_ai-guard\namastan-community_ai-guard-x\n' >"$T/nets"
expect "probe: only the exact <project>_ai-guard network is reported" test "$(MODE=networks probe)" = amastan-community_ai-guard
printf 'bridge\nother_ai-guard\n' >"$T/nets"
expect "probe: another project's ai-guard network is not reported" test -z "$(MODE=networks probe)"
printf 'amastan-community_ai-guard-sock\namastan-community_ai-guard-sock2\n' >"$T/vols"
expect "probe: only the exact <project>_ai-guard-sock volume is reported" test "$(MODE=volumes probe)" = amastan-community_ai-guard-sock
: >"$T/vols"
expect "probe: no volume prints nothing" test -z "$(MODE=volumes probe)"

switched() { # switched STEP WANT OLD MARK: check_switched with vm_probe answering from PROBE_* variables
  local step=$1 want=$2 old=$3 mark=$4
  (
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    vm_probe() {
      case $1 in
        rendered-guard) printf '%s\n' "$P_RENDERED" ;;
        envoy) printf '%s\n' "$P_ENVOY" ;;
        guards) [[ -n $P_GUARDS ]] && printf '%s\n' "$P_GUARDS"; return 0 ;;
        networks) [[ -n ${P_NETS:-} ]] && printf '%s\n' "$P_NETS"; return 0 ;;
        volumes) [[ -n ${P_VOLS:-} ]] && printf '%s\n' "$P_VOLS"; return 0 ;;
        *) return 1 ;;
      esac
    }
    check_switched "$step" "$want" "$old" "$mark"
    printf 'PASS=%s FAIL=%s\n' "$PASS" "$FAIL"
  )
}
OLD="aaaaaaaaaaaa1111 1000" MARK=2000
got=$(P_RENDERED=true P_ENVOY="bbbbbbbbbbbb2222 2005" P_GUARDS="" switched 1c true "$OLD" "$MARK")
expect "1c: guard rendered on and envoy-a recreated after the switch: two ok" \
  bash -c '[[ $1 == *"ok   1c rendered wasm_plugin_config.json: ai_guard.enabled true"* && $1 == *"ok   1c envoy-a recreated by the switch"* && $1 == *"PASS=2 FAIL=0"* ]]' _ "$got"
got=$(P_RENDERED=false P_ENVOY="bbbbbbbbbbbb2222 2005" P_GUARDS="" switched 1c true "$OLD" "$MARK")
expect "1c: rendered still off fails" bash -c '[[ $1 == *"FAIL 1c rendered ai_guard.enabled is '"'"'false'"'"' (want true)"* && $1 == *"PASS=1 FAIL=1"* ]]' _ "$got"
got=$(P_RENDERED=true P_ENVOY="aaaaaaaaaaaa1111 1000" P_GUARDS="" switched 1c true "$OLD" "$MARK")
expect "1c: the same envoy-a container fails (not recreated)" bash -c '[[ $1 == *"FAIL 1c envoy-a not recreated by the switch"* && $1 == *"PASS=1 FAIL=1"* ]]' _ "$got"
got=$(P_RENDERED=true P_ENVOY="bbbbbbbbbbbb2222 1999" P_GUARDS="" switched 1c true "$OLD" "$MARK")
expect "1c: an envoy-a created before the switch fails" bash -c '[[ $1 == *"FAIL 1c envoy-a not recreated by the switch"* ]]' _ "$got"
got=$(P_RENDERED=true P_ENVOY="none 0" P_GUARDS="" switched 1c true "$OLD" "$MARK")
expect "1c: no envoy-a fails" bash -c '[[ $1 == *"FAIL 1c envoy-a not recreated by the switch"* ]]' _ "$got"
got=$(P_RENDERED=false P_ENVOY="cccccccccccc3333 2001" P_GUARDS="" switched 9 false "$OLD" "$MARK")
expect "9: off side rendered off, envoy-a recreated, no ai-guard container, network or volume: five ok" \
  bash -c '[[ $1 == *"ok   9 rendered wasm_plugin_config.json: ai_guard.enabled false"* && $1 == *"ok   9 envoy-a recreated"* && $1 == *"ok   9 no ai-guard container left"* && $1 == *"ok   9 no ai-guard network left"* && $1 == *"ok   9 no ai-guard-sock volume left"* && $1 == *"PASS=5 FAIL=0"* ]]' _ "$got"
got=$(P_RENDERED=false P_ENVOY="cccccccccccc3333 2001" P_GUARDS="" P_NETS="amastan-community_ai-guard" switched 9 false "$OLD" "$MARK")
expect "9: a leftover ai-guard network fails" bash -c '[[ $1 == *"FAIL 9 ai-guard network left: amastan-community_ai-guard"* && $1 == *"PASS=4 FAIL=1"* ]]' _ "$got"
got=$(P_RENDERED=false P_ENVOY="cccccccccccc3333 2001" P_GUARDS="" P_VOLS="amastan-community_ai-guard-sock" switched 9 false "$OLD" "$MARK")
expect "9: a leftover ai-guard-sock volume fails" bash -c '[[ $1 == *"FAIL 9 ai-guard-sock volume left: amastan-community_ai-guard-sock"* && $1 == *"PASS=4 FAIL=1"* ]]' _ "$got"
got=$(P_RENDERED=false P_ENVOY="cccccccccccc3333 2001" P_GUARDS="amastan-community-ai-guard-1" switched 9 false "$OLD" "$MARK")
expect "9: a leftover ai-guard container fails" bash -c '[[ $1 == *"FAIL 9 ai-guard container left: amastan-community-ai-guard-1"* && $1 == *"PASS=4 FAIL=1"* ]]' _ "$got"

mirror_case() { # mirror_case ORIG RESTORE_RC: step 9 with stubs; prints the call order and the counters
  local orig=$1 rrc=$2 msrc=${3:-0}
  (
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    order=()
    vm_probe() {
      echo "probe:$1" >>"$T/order"
      case $1 in
        now) echo 2000 ;; envoy) [[ -s $T/restored ]] && echo "dddddddddddd4444 2003" || echo "aaaaaaaaaaaa1111 1000" ;;
        rendered-guard) echo false ;; guards|networks|volumes) : ;;
      esac
    }
    modules_switch() { echo "modules:$1" >>"$T/order"; echo yes >"$T/restored"; return "$MSRC"; }
    remote_stack() { echo "restore:$1" >>"$T/order"; return "$RRC"; }
    remove_created_guard() { echo "remove-created-guard" >>"$T/order"; }
    ORIG_MODULES=$orig ORIG_NO_GUARD=1 STACK_CHANGED=1 LEAVE_ON=0 GUARD_STOPPED=0 RRC=$rrc MSRC=$msrc
    restore_and_mirror
    printf 'PASS=%s FAIL=%s SKIP=%s STACK_CHANGED=%s\n' "$PASS" "$FAIL" "$SKIP" "$STACK_CHANGED"
    printf 'ORDER=%s\n' "$(paste -sd, "$T/order")"
    (exit 0); cleanup
  )
}
rm -f "$T/order" "$T/restored"
got=$(mirror_case "" 0)
expect "9: switch off with the product verb, the module-off checks, then restore byte for byte, then the test's own guard removal; no second restore" \
  bash -c '[[ $1 == *"restore ok"* && $1 == *"PASS=5 FAIL=0 SKIP=0 STACK_CHANGED=0"* && $1 == *"ORDER=probe:now,probe:envoy,modules:off,probe:rendered-guard,probe:envoy,probe:guards,probe:networks,probe:volumes,restore:restore,remove-created-guard"* && $(grep -c "restoring runtime.env" <<<"$1") == 1 ]]' _ "$got"
rm -f "$T/order" "$T/restored"
got=$(mirror_case "dlp,ai_guard" 0)
expect "9: original with ai_guard on: restore, module-off checks skipped" \
  bash -c '[[ $1 == *"skip 9 original modules have ai_guard on"* && $1 == *"PASS=0 FAIL=0 SKIP=1 STACK_CHANGED=0"* ]]' _ "$got"
rm -f "$T/order" "$T/restored"
got=$(mirror_case "" 4)
expect "9: a failed restore is a FAIL, reported once, no retry in the trap (the module-off checks ran before it)" \
  bash -c '[[ $1 == *"FAIL 9 restore failed (exit 4)"* && $1 == *"PASS=5 FAIL=1 SKIP=0 STACK_CHANGED=0"* && $1 != *"remove-created-guard"* && $(grep -c "restoring runtime.env" <<<"$1") == 1 ]]' _ "$got"
rm -f "$T/order" "$T/restored"
got=$(mirror_case "" 0 1)
expect "9: a failing 'amastan modules off ai_guard' is a FAIL, no module-off checks, the restore still runs" \
  bash -c '[[ $1 == *"FAIL 9 amastan modules off ai_guard failed"* && $1 == *"restore ok"* && $1 != *"probe:rendered-guard"* && $1 == *"ORDER=probe:now,probe:envoy,modules:off,restore:restore,remove-created-guard"* && $1 == *"PASS=0 FAIL=1"* ]]' _ "$got"
out=$(bash "$HERE/test_ai_guard_image.sh" --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 --original-modules dlp --dry-run 2>&1)
expect "dry-run lists the toggle checks 1c and 9 and no removal of the generated files" \
  bash -c '[[ $1 == *"1c "*"ai_guard.enabled true"*"envoy-a recreated"* && $1 == *"9 "*"ai_guard.enabled false"*"no ai-guard container"* && $1 != *"rm <repo>/config/generated"* && $1 != *"rm the generated"* ]]' _ "$out"
# ---- M2: after the restore the test looks again (find_guard) instead of reusing the old GUARD name;
# it removes only a container that is still there, says what it found, and never aborts the run.
leftover_case() { # leftover_case PS_OUT RM_RC: GUARD holds the old name; prints log, rm calls, and whether the run went on
  local ps_out=$1 rm_rc=$2
  : >"$T/rm2.log"
  (
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"        # also turns on set -e, as in a real run
    PSOUT=$ps_out RMRC=$rm_rc
    vm() {
      case $1 in
        *"docker rm -f"*) printf 'RM[%s]\n' "$1" >>"$T/rm2.log"; return "$RMRC" ;;
        *"docker ps -a"*) printf '%s' "$PSOUT" ;;
      esac
      return 0
    }
    vm_probe() { case $1 in now) echo 2000 ;; envoy) echo "aaaaaaaaaaaa1111 1000" ;; rendered-guard) echo false ;; settled) echo settled ;; esac; }
    remote_stack() { return 0; }
    GUARD=amastan-community-ai-guard-1 ORIG_MODULES="" ORIG_NO_GUARD=1 STACK_CHANGED=1 LEAVE_ON=0
    restore_and_mirror
    echo "RUN-WENT-ON"
  )
  printf '|RM=%s' "$(cat "$T/rm2.log")"
}
got=$(leftover_case "" 0)
expect "M2: guard already removed by the product: no rm, says none found, no 'created by the test' line" \
  bash -c '[[ $1 == *"|RM=" && $1 == *"no ai-guard container left after the restore"* && $1 != *"created by the test"* && $1 == *RUN-WENT-ON* ]]' _ "$got"
got=$(leftover_case "amastan-community-ai-guard-2" 0)
expect "M2: a guard still there is the one removed (found name, not the old GUARD), and said so" \
  bash -c '[[ $1 == *"|RM=RM[docker rm -f '"'"'amastan-community-ai-guard-2'"'"']" && $1 == *"found ai-guard container amastan-community-ai-guard-2 after the restore; removed it"* && $1 == *RUN-WENT-ON* ]]' _ "$got"
got=$(leftover_case "amastan-community-ai-guard-2" 255)
expect "M2: a failed removal (transport) is reported and never stops the run under set -e" \
  bash -c '[[ $1 == *"could not remove it"* && $1 == *RUN-WENT-ON* ]]' _ "$got"
# ---- M3: "envoy-a recreated" needs pre-switch evidence: a VM clock mark and the old envoy-a id.
# If either pre-switch probe failed (or there was no envoy-a before), the check FAILs, never passes.
NEW="bbbbbbbbbbbb2222 2005"
for pre in "none 0|2000|no envoy-a" "|2000|envoy probe failed" "aaaaaaaaaaaa1111 1000|0|clock mark 0" "aaaaaaaaaaaa1111 1000||clock probe failed"; do
  IFS='|' read -r old_e mark_e why <<<"$pre"
  got=$(P_RENDERED=true P_ENVOY="$NEW" P_GUARDS="" switched 1c true "$old_e" "$mark_e")
  expect "M3: $why before the switch -> FAIL no pre-switch evidence, not ok" \
    bash -c '[[ $1 == *"FAIL 1c envoy-a recreated: no pre-switch evidence"* && $1 != *"ok   1c envoy-a recreated"* && $1 == *"PASS=1 FAIL=1"* ]]' _ "$got"
done
got=$(
  exec 2>&1
  export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
  set --
  # shellcheck source=/dev/null
  source "$HERE/test_ai_guard_image.sh"
  restored=0
  vm() { [[ $1 == *"modules off"* ]] && restored=1; return 0; }
  vm_probe() { # the pre-switch probes fail (transport); after the verb they answer
    [[ $1 == settled ]] && { echo settled; return 0; }
    ((restored)) || return 1
    case $1 in envoy) echo "dddddddddddd4444 2003" ;; rendered-guard) echo false ;; guards|networks|volumes) : ;; esac
  }
  remote_stack() { return 0; }
  remove_created_guard() { :; }
  ORIG_MODULES="" ORIG_NO_GUARD=1 STACK_CHANGED=1 LEAVE_ON=0
  restore_and_mirror
  printf 'PASS=%s FAIL=%s\n' "$PASS" "$FAIL"
)
expect "M3: step 9 with failed pre-switch probes reports no pre-switch evidence" \
  bash -c '[[ $1 == *"FAIL 9 envoy-a recreated: no pre-switch evidence"* && $1 == *"PASS=4 FAIL=1"* ]]' _ "$got"

# ======================================================================================================
# Task 18: the product verb, the settled probe, steps 10-16, 8d and 14, the token file check, cleanup.
# A fake VM answers the Admin API the way the sidecar does (shapes from sidecar/app/ai_pack/admin_routes.py),
# serves the signed fixtures through the base64 path, and logs every command it is given so that the
# secret checks can look at what would have been on the VM's command line. Nothing leaves this host.
# ======================================================================================================
FX="$T/fx"; mkdir -p "$FX/st"
openssl genpkey -algorithm ed25519 -out "$FX/key.pem" 2>/dev/null
openssl pkey -in "$FX/key.pem" -pubout -out "$FX/pub.pem" 2>/dev/null
printf '{"summary":{"sent":9,"ok":true},"cases":[]}' >"$FX/report.json"
openssl pkeyutl -sign -rawin -inkey "$FX/key.pem" -in "$FX/report.json" -out "$FX/report.sig" 2>/dev/null
printf '{"seq_from":1,"seq_to":7,"rows":7}' >"$FX/checkpoint.json"
openssl pkeyutl -sign -rawin -inkey "$FX/key.pem" -in "$FX/checkpoint.json" -out "$FX/checkpoint.sig" 2>/dev/null
printf 'SECRET-ADMIN-TOKEN-XYZ\n' >"$T/adm.tok"; chmod 600 "$T/adm.tok"
cat >"$T/stub.sh" <<'STUB'
# sourced after the image script: a fake vm() for the Admin API on the VM, scenario from SC_* variables
CMDS=$T/cmds.log; ST=$FX/st
CP_DEFAULT='{"seq_to":7,"rows":7}'; CPLIST_DEFAULT='{"checkpoints":[{"seq_to":7}]}'
: >"$CMDS"
n_of() { local f=$ST/$1; local n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$f"; echo "$n"; }
reply() { printf '%s\n%s' "$2" "$1"; }   # reply CODE BODY -> "<body>\n<code>"
vm() {
  local cmd=$1 hdr="" method path
  printf '%s\n' "$cmd" >>"$CMDS"
  [[ $cmd == *"@-"* ]] && hdr=$(cat)
  [[ -n $hdr ]] && printf 'HDR %s\n' "${hdr%% *}" >>"$CMDS"   # only the scheme word, like a log would see argv
  case $cmd in
    "sudo -n amastan modules "*) printf 'VERB %s\n' "$cmd" >>"$CMDS"; return "${SC_VERB_RC:-0}" ;;
    *"docker exec -i"*"python -c"*) printf '%s' "${SC_SHARED:-shared_ok}"; return 0 ;;
    "sudo -n bash -s -- 'now'"*) printf '1000\n'; return 0 ;;
    "sudo -n bash -s -- 'settled'"*) printf '%s\n' "${SC_SETTLED:-settled}"; return 0 ;;
  esac
  method=$(printf '%s' "$cmd" | sed -n "s/.*-X \([A-Z]*\) .*/\1/p")
  path=$(printf '%s' "$cmd" | sed -n "s#.*http://127.0.0.1:8010\([^']*\)'.*#\1#p")
  if [[ $cmd == *"| base64 -w0"* ]]; then   # binary-safe download
    case $path in
      */drill/runs/*/report.json) base64 -w0 "$FX/report.json" ;;
      */drill/runs/*/report.sig) base64 -w0 "${SC_SIG:-$FX/report.sig}" ;;
      */chain/checkpoints/*/checkpoint.json) base64 -w0 "$FX/checkpoint.json" ;;
      */chain/checkpoints/*/checkpoint.sig) base64 -w0 "$FX/checkpoint.sig" ;;
      */proof/public-key.pem) base64 -w0 "$FX/pub.pem" ;;
    esac
    return 0
  fi
  printf 'API %s %s\n' "$method" "$path" >>"$CMDS"
  case "$method $path" in
    "POST /api/v1/ai-guard/drill") reply 202 '{"id":"0123456789abcdef"}' ;;
    "GET /api/v1/ai-guard/drill/runs/0123456789abcdef")
      if (( $(n_of drillpoll) <= ${SC_DRILL_RUNNING:-0} )); then reply 202 '{"id":"x","state":"running"}'
      else reply 200 "{\"id\":\"x\",\"ok\":true,\"summary\":{\"sent\":9,\"caught\":9,\"leaked\":${SC_LEAKED:-0},\"ok\":${SC_DRILL_OK:-true}}}"; fi ;;
    "POST /api/v1/ai-guard/chain/checkpoint") reply 200 "${SC_CP:-$CP_DEFAULT}" ;;
    "GET /api/v1/ai-guard/chain/checkpoints?limit=1") reply 200 "${SC_CPLIST:-$CPLIST_DEFAULT}" ;;
    "GET /api/v1/admin/dlp/events?limit=20")
      # VM clock is 1000 (the 'now' probe). Fresh row: 1005; stale row from an earlier run: 990.
      [[ -n ${SC_EVENTS_CODE:-} ]] && { reply "$SC_EVENTS_CODE" '{"detail":"x"}'; return 0; }
      local ts_new ts_old; ts_new=$(date -u -d @1005 +%Y-%m-%dT%H:%M:%S+00:00); ts_old=$(date -u -d @990 +%Y-%m-%dT%H:%M:%S.123456)
      local stale="{\"channel\":\"ai_prompt\",\"timestamp\":\"$ts_old\",\"note\":\"card_number\"}"
      local evn; evn=$(n_of evpoll)
      if [[ -n ${SC_EVENT_STALE_ONLY:-} ]]; then reply 200 "{\"items\":[{\"channel\":\"web\",\"timestamp\":\"$ts_new\"},$stale]}"
      elif (( evn < ${SC_EVENT_AT:-1} )); then reply 200 "{\"items\":[{\"channel\":\"web\",\"timestamp\":\"$ts_new\"},$stale]}"
      else reply 200 "{\"items\":[{\"channel\":\"ai_prompt\",\"timestamp\":\"$ts_new\",\"note\":\"${SC_EVENT_NOTE:-card_number}\"},$stale]}"; fi ;;
    "GET /api/v1/ai-guard/chain/verify") reply 200 "{\"ok\":${SC_VERIFY:-true},\"rows\":7}" ;;
    "GET /api/v1/honesty/status")
      if (( $(n_of rowspoll) <= ${SC_ROWS_LATE:-0} )); then rows='{"id":"ai_guard_cluster","status":"unknown"},{"id":"ai_guard_policy","status":"ok"},{"id":"ai_guard_drill","status":"ok"}'
      else rows="{\"id\":\"ai_guard_cluster\",\"status\":\"ok\"},{\"id\":\"ai_guard_policy\",\"status\":\"${SC_POLICY:-ok}\"},{\"id\":\"ai_guard_drill\",\"status\":\"ok\"},{\"id\":\"ai_guard_chain\",\"status\":\"ok\"},{\"id\":\"ai_guard_gap\",\"status\":\"ok\"}"; fi
      reply 200 "{\"sensors\":[$rows]}" ;;
    "GET /api/v1/ai-guard/rules") reply 200 "{\"revision\":$(cat "$ST/rev" 2>/dev/null || echo 4),\"keywords\":[]}" ;;
    "POST /api/v1/ai-guard/rules/keywords")
      [[ ${SC_CREATE_FAIL:-0} == 1 ]] && { reply 422 '{"detail":{"code":"invalid"}}'; return 0; }
      local k=$(n_of kwid); echo $((k + 10)) >"$ST/rev"; echo "$cmd" | grep -o '"phrases":\["[^"]*"\]' >>"$ST/created"
      reply 200 "{\"id\":\"kw$k\",\"state\":\"preview\",\"revision\":$((k + 10))}" ;;
    "PATCH /api/v1/ai-guard/rules/keywords/"*) echo "$path" >>"$ST/enforced"; echo PATCH >>"$ST/order"; echo "$cmd" | grep -q '"state":"enforce"' && reply 200 '{"revision":99}' || reply 422 '{}' ;;
    "DELETE /api/v1/ai-guard/rules/keywords/"*) echo "$path" >>"$ST/deleted"; reply 200 '{"revision":98}' ;;
    "GET /api/v1/ai-guard/tools") reply "${SC_TOOLS_CODE:-409}" '{"detail":{"code":"module_off","module":"ai_guard"}}' ;;
    "GET /admin/edition") reply 200 "{\"edition\":\"x\",\"modules_available\":{\"ai_guard\":${SC_AVAIL:-true}}}" ;;
    "POST /admin/endpoints/enrollment-codes") reply 200 '{"code":"abcdefgh12345678","code_id":"cid1"}' ;;
    "POST /pilot/enroll")
      local d=$(n_of dev)
      [[ -n ${SC_ENROLL_CODE:-} && $d -ge ${SC_ENROLL_AT:-1} ]] && { reply "$SC_ENROLL_CODE" '{"detail":{"code":"SEAT_LIMIT"}}'; return 0; }
      reply 200 "{\"device_id\":\"dev$d\",\"device_token\":\"SECRET-DEVICE-TOKEN-$d\",\"tenant_id\":\"global\",\"status\":\"active\"}" ;;
    "POST /pilot/heartbeat") [[ ${SC_HB_CODE:-200} == 200 ]] && reply 200 '{"status":"ok"}' || reply "$SC_HB_CODE" '{}' ;;
    "GET /admin/endpoints?status=live&limit=500")
      reply 200 "{\"items\":[{\"device_id\":\"dev1\",\"last_ip\":\"127.0.0.1\"},{\"device_id\":\"dev2\",\"last_ip\":\"${SC_IP2:-127.0.0.1}\"}]}" ;;
    "POST /admin/endpoints/dev"*"/revoke") echo "$path" >>"$ST/revoked"; reply 200 '{}' ;;
    "DELETE /admin/endpoints/enrollment-codes/"*) echo "$path" >>"$ST/codes_deleted"; reply 200 '{}' ;;
    "DELETE /admin/endpoints/dev"*) echo "$path" >>"$ST/dev_deleted"; reply 200 '{}' ;;
    *) reply 404 '{"detail":"not stubbed"}' ;;
  esac
}
sleep() { :; }
curl() { # the host side proxy requests: -w tells which kind
  local w="" a prev=""
  for a in "$@"; do [[ $prev == -w ]] && w=$a; prev=$a; done
  echo "PROXYREQ" >>"$ST/proxy"; echo PROXYREQ >>"$ST/order"
  if [[ $w == *time_total* ]]; then
    local n=$(n_of lat); printf '%s' "${SC_LAT_CODE:-401} 0.$(printf '%03d' $((99 + n)))"
  else
    case ${SC_PROXY:-blocked} in
      blocked) printf '{"error":{"code":"custom_rule"}}\n403' ;;
      late) if (( $(n_of late) >= 3 )); then printf '{"error":{"code":"custom_rule"}}\n403'; else printf '{"error":{"message":"bad key"}}\n401'; fi ;;
      preview_then_block) if (( $(n_of ptb) >= 2 )); then printf '{"error":{"code":"custom_rule"}}\n403'; else printf '{"error":{"message":"bad key"}}\n401'; fi ;;
      pass) printf '{"error":{"message":"incorrect key"}}\n401' ;;
    esac
  fi
}
STUB
step_run() { # step_run SCENARIO_VARS... -- COMMAND: fresh state, the stub, the real functions; prints output + counters
  local cmd=${*: -1}; local vars=("${@:1:$#-1}")
  rm -rf "$FX/st"; mkdir -p "$FX/st"
  (
    exec 2>&1
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1
    set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    set +e
    for v in ${vars[@]+"${vars[@]}"}; do export "$v"; done
    source "$T/stub.sh"
    ADMIN_TOK=$T/adm.tok; WORKDIR=$(mktemp -d "$T/wd.XXXXXX"); PROXY=http://127.0.0.1:1; CA_FILE=$FX/pub.pem; GUARD=g1; VENDOR=${VENDOR:-0}
    PASS=0; FAIL=0; SKIP=0
    eval "$cmd"
    printf 'PASS=%s FAIL=%s SKIP=%s\n' "$PASS" "$FAIL" "$SKIP"
  )
}
has() { [[ $1 == *"$2"* ]]; }

# --- the product verb (1b / 9) and the settled probe ---
got=$(step_run 'modules_switch on; echo "rc=$?"; grep -c "^VERB sudo -n amastan modules on ai_guard --yes$" "$CMDS"')
expect "1b: modules_switch on runs 'sudo -n amastan modules on ai_guard --yes' on the VM, then waits for settled" bash -c '[[ $1 == *"rc=0"* && $1 == *$'"'"'\n1\n'"'"'* ]]' _ "$got"
got=$(step_run 'modules_switch off; grep "^VERB" "$CMDS"')
expect "9: modules_switch off runs 'amastan modules off ai_guard --yes'" has "$got" "VERB sudo -n amastan modules off ai_guard --yes"
got=$(step_run SC_VERB_RC=1 'modules_switch on; echo "rc=$?"')
expect "1b: a failing verb is reported and returns non-zero" bash -c '[[ $1 == *"amastan modules on ai_guard failed (exit 1)"* && $1 == *"rc=1"* ]]' _ "$got"
got=$(step_run SC_SETTLED=timeout 'modules_switch on; echo "rc=$?"')
expect "1b: a stack that does not settle fails" bash -c '[[ $1 == *"stack not settled"* && $1 == *"rc=1"* ]]' _ "$got"
cat >"$T/bin/systemctl-act" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat >"$T/bin/docker-start" <<'SH'
#!/usr/bin/env bash
[[ $1 == ps ]] && printf 'Up 2 seconds (health: starting)\n'
exit 0
SH
chmod +x "$T/bin/systemctl-act" "$T/bin/docker-start"
settled_probe() { # settled_probe DOCKER
  local dk=$1
  (
    export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1; set --
    # shellcheck source=/dev/null
    source "$HERE/test_ai_guard_image.sh"
    AMASTAN_TEST_DOCKER="$dk" AMASTAN_TEST_SYSTEMCTL="$T/bin/systemctl-act" AMASTAN_TEST_WAIT_S=2 AMASTAN_TEST_POLL_S=1 \
      bash -s -- settled "$ROOT" amastan-community <<<"$REMOTE_PROBE"
  ) 2>&1
}
expect "probe settled: unit active, nothing starting prints 'settled'" test "$(settled_probe "$T/bin/docker")" = settled
expect "probe settled: a container still starting ends in 'timeout'" test "$(settled_probe "$T/bin/docker-start")" = timeout

# --- step 10: the drill ---
got=$(step_run 'drill_step')
expect "10: drill started (202), summary ok and leaked 0, report verifies with openssl, a changed report does not" \
  bash -c '[[ $1 == *"ok   10a drill summary ok, leaked 0 (sent 9, caught 9)"* && $1 == *"ok   10b report.json verifies"* && $1 == *"ok   10c a report with one byte added does not verify"* && $1 == *"PASS=3 FAIL=0"* ]]' _ "$got"
got=$(step_run SC_DRILL_RUNNING=3 'drill_step')
expect "10: a drill still running for 3 polls is waited for (202 then 200)" has "$got" "ok   10a"
got=$(step_run SC_DRILL_RUNNING=99 'drill_step')
expect "10: a drill that never finishes fails after the wait (25 polls)" has "$got" "FAIL 10 drill run 0123456789abcdef not finished after 120 s"
got=$(step_run SC_LEAKED=1 SC_DRILL_OK=false 'drill_step')
expect "10: leaked 1 / summary not ok fails" has "$got" "FAIL 10a drill summary ok='false' leaked='1'"
head -c 64 /dev/urandom >"$FX/bad.sig"
got=$(step_run SC_SIG="$FX/bad.sig" 'drill_step')
expect "10: a report.sig that does not verify fails" has "$got" "FAIL 10b report signature does not verify"

# --- step 6: the ai_prompt event is waited for (1 s polls, up to 10 s) ---
STEP6='CARD=4111""1111""1111""1111; EVENT_MARK=1000; EVENT_POLL_S=1; sleep() { echo "sleep $1" >>"$CMDS"; }; leak_event_step; echo "reads=$(cat "$ST/evpoll")"; echo "sleeps=$(grep -c "^sleep" "$CMDS")"'
got=$(step_run SC_EVENT_AT=3 "$STEP6")
expect "6: the event appears on the third read: ok after two 1 s waits" \
  bash -c '[[ $1 == *"ok   6 ai_prompt event listed, no card number in it"* && $1 == *"reads=3"* && $1 == *"sleeps=2"* && $1 == *"PASS=1 FAIL=0"* ]]' _ "$got"
got=$(step_run SC_EVENT_AT=999 "$STEP6")
expect "6: the event never appears: FAIL after the 10 s wait (11 reads, 10 waits)" \
  bash -c '[[ $1 == *"FAIL 6 no ai_prompt event from step 5"* && $1 == *"reads=11"* && $1 == *"sleeps=10"* && $1 == *"PASS=0 FAIL=1"* ]]' _ "$got"
got=$(step_run SC_EVENT_STALE_ONLY=1 "$STEP6")
expect "6: only an older ai_prompt row (an earlier run's) is listed: FAIL after the 10 s wait, no pass on the stale row" \
  bash -c '[[ $1 == *"FAIL 6 no ai_prompt event from step 5"* && $1 == *"reads=11"* && $1 == *"sleeps=10"* && $1 == *"PASS=0 FAIL=1"* ]]' _ "$got"
got=$(step_run SC_EVENTS_CODE=401 "$STEP6")
expect "6: an API answer other than 200 fails with the HTTP code" has "$got" "FAIL 6 GET /api/v1/admin/dlp/events answered HTTP '401' (want 200)"
got=$(step_run 'CARD=x; EVENT_MARK=; leak_event_step')
expect "6: no VM clock reading before step 5 fails" has "$got" "FAIL 6 no VM clock reading before step 5"
got=$(step_run SC_EVENT_AT=2 SC_EVENT_NOTE=4111111111111111 "$STEP6")
expect "6: a full card number in the answer that listed the event still fails" has "$got" "FAIL 6 event listed but a full card number appears in it"

# --- step 11: checkpoint and verify ---
got=$(step_run 'chain_step')
expect "11: checkpoint made, verify ok, .json and .sig verify with openssl" \
  bash -c '[[ $1 == *"ok   11a checkpoint made, seq_to 7"* && $1 == *"ok   11b GET /chain/verify ok"* && $1 == *"ok   11c checkpoint.json verifies"* && $1 == *"PASS=3 FAIL=0"* ]]' _ "$got"
got=$(step_run SC_CP=null 'chain_step')
expect "11: 'null' (nothing new) takes the newest existing checkpoint" has "$got" "ok   11a checkpoint: nothing new; newest existing is 7"
got=$(step_run SC_CP=null 'SC_CPLIST=x; chain_step')
expect "11: nothing new and none existing fails" has "$got" "FAIL 11a no checkpoint made and none exists"
got=$(step_run SC_VERIFY=false 'chain_step')
expect "11: verify not ok fails" has "$got" "FAIL 11b chain verify: HTTP '200' ok='false'"

# --- step 12: doctor rows ---
got=$(step_run 'wait_rows_ok "$ADMIN_TOK" ai_guard_cluster ai_guard_policy ai_guard_drill; echo " rc=$?"')
expect "12: cluster, policy, drill ok on the first poll" has "$got" "ai_guard_cluster=ok ai_guard_policy=ok ai_guard_drill=ok rc=0"
got=$(step_run SC_ROWS_LATE=2 'wait_rows_ok "$ADMIN_TOK" ai_guard_cluster ai_guard_policy ai_guard_drill; echo " rc=$?"')
expect "12: a cluster row that turns ok on the third poll passes" has "$got" "ai_guard_cluster=ok ai_guard_policy=ok ai_guard_drill=ok rc=0"
got=$(step_run SC_ROWS_LATE=999 'wait_rows_ok "$ADMIN_TOK" ai_guard_cluster ai_guard_policy ai_guard_drill; echo " rc=$?"')
expect "12: a row that never turns ok fails after the wait" has "$got" "ai_guard_cluster=unknown ai_guard_policy=ok ai_guard_drill=ok rc=1"
got=$(step_run SC_POLICY=degraded 'wait_rows_ok "$ADMIN_TOK" ai_guard_cluster ai_guard_policy ai_guard_drill; echo " rc=$?"')
expect "12: a degraded policy row fails" has "$got" "ai_guard_policy=degraded"

# --- step 13: keyword rule ---
got=$(step_run 'keyword_step; echo "deleted=$(wc -l <"$ST/deleted")"; echo "proxy=$(wc -l <"$ST/proxy")"')
expect "13: without the vendor flag: create, (13a skipped), enforce, 403 custom_rule, delete; exactly one proxy request" \
  bash -c '[[ $1 == *"ok   13 keyword rule created (preview)"* && $1 == *"skip 13a"* && $1 == *"ok   13b"* && $1 == *"ok   13c enforced rule: 403 custom_rule"* && $1 == *"ok   13d keyword rule deleted"* && $1 == *"deleted=1"* && $1 == *"proxy=1"* && $1 == *"FAIL=0 SKIP=1"* ]]' _ "$got"
got=$(step_run SC_PROXY=preview_then_block 'VENDOR=1; keyword_step; echo "proxy=$(wc -l <"$ST/proxy")"' )
expect "13: with the vendor flag: preview pass checked first (13a), then one request for 13c" \
  bash -c '[[ $1 == *"ok   13a preview: the phrase passes (401"* && $1 == *"ok   13c"* && $1 == *"FAIL=0 SKIP=0"* && $1 == *"proxy=2"* ]]' _ "$got"
got=$(step_run 'sleep() { echo "sleep $1" >>"$ST/order"; }; keyword_step; tr "\n" " " <"$ST/order"')
expect "13: the 15 s wait comes after the enforce and before the request is sent; one request" \
  bash -c '[[ $1 == *"PATCH sleep 15 PROXYREQ "* && $(grep -c PROXYREQ "$2/order") == 1 ]]' _ "$got" "$FX/st"
got=$(step_run SC_PROXY=late 'VENDOR=1; keyword_step; echo "proxy=$(wc -l <"$ST/proxy")"')
expect "13: a rule not yet enforced (not 403) is not retried: FAIL 13c with the new message, one 13c request" \
  bash -c '[[ $1 == *"FAIL 13c enforced rule: got '"'"'401 '"'"' (want 403 custom_rule; the rule had 15 s to reach the guard)"* && $1 == *"proxy=2"* ]]' _ "$got"
got=$(step_run SC_PROXY=pass 'keyword_step; echo "proxy=$(wc -l <"$ST/proxy")"; echo "deleted=$(wc -l <"$ST/deleted")"')
expect "13: a rule that does not block fails 13c with one request only, and the rule is still deleted" \
  bash -c '[[ $1 == *"FAIL 13c enforced rule: got '"'"'401 '"'"' (want 403 custom_rule; the rule had 15 s to reach the guard)"* && $1 == *"ok   13d keyword rule deleted"* && $1 == *"proxy=1"* && $1 == *"deleted=1"* ]]' _ "$got"
got=$(step_run SC_CREATE_FAIL=1 'keyword_step')
expect "13: a rule that cannot be created fails without any proxy request" bash -c '[[ $1 == *"FAIL 13 could not create the keyword rule"* && ! -e $2/proxy ]]' _ "$got" "$FX/st"
got=$(step_run SC_POLICY=degraded 'keyword_step; echo "proxy=$(cat "$ST/proxy" 2>/dev/null | wc -l) deleted=$(wc -l <"$ST/deleted")"')
expect "13: policy row never ok and no flag: 13b FAIL, 13c skipped with its message, no proxy request, rule deleted" \
  bash -c '[[ $1 == *"FAIL 13b doctor row ai_guard_policy"* && $1 == *"skip 13c (enforcement not confirmed; needs --with-vendor-request)"* && $1 == *"ok   13d keyword rule deleted"* && $1 == *"proxy=0 deleted=1"* ]]' _ "$got"
got=$(step_run SC_POLICY=degraded 'VENDOR=1; keyword_step; echo "proxy=$(cat "$ST/proxy" 2>/dev/null | wc -l)"')
expect "13: policy row never ok but the vendor flag given: 13c still tries" bash -c '[[ $1 == *"FAIL 13b"* && $1 == *"ok   13c"* ]]' _ "$got"
got=$(step_run SC_PROXY=blocked 'VENDOR=1; keyword_step')
expect "13: with the flag a preview that answers 403 fails 13a" has "$got" "FAIL 13a preview: got '403' (want a vendor answer, not 403)"
got=$(step_run 'kw_create a b block; kw_create c d warn; echo "left=${CLEAN_RULES[*]}"; cleanup_created; echo "after=${#CLEAN_RULES[@]} deleted=$(wc -l <"$ST/deleted")"')
expect "13: rules left behind are deleted by the exit-trap cleanup" has "$got" "left=kw1 kw2"$'\n'"after=0 deleted=2"

# --- step 15: two devices on one address ---
got=$(step_run 'shared_step; cleanup_created; echo "rev=$(wc -l <"$ST/revoked") dev_del=$(wc -l <"$ST/dev_deleted") code_del=$(wc -l <"$ST/codes_deleted")"')
expect "15: two devices heartbeat on one address, shared_until written by this step with the second device's binding; devices and code cleaned up" \
  bash -c '[[ $1 == *"ok   15 Redis source_by_ip: shared_until written by this step"* && $1 == *"rev=2 dev_del=2 code_del=1"* && $1 == *"FAIL=0"* ]]' _ "$got"
expect "15: the Redis probe is given the earliest acceptable shared_until (VM clock 1000 + 900 s) and the second device" \
  bash -c "grep -q \"'global' '127.0.0.1' '1900' 'dev2'\" \"\$1\"" _ "$T/cmds.log"
got=$(step_run SC_SHARED=shared_until_missing 'shared_step')
expect "15: no shared_until in Redis fails" has "$got" "FAIL 15 Redis source_by_ip for the shared address: 'shared_until_missing'"
got=$(step_run SC_SHARED=shared_until_stale 'shared_step')
expect "15: a shared_until left from an earlier run (stale) fails" has "$got" "FAIL 15 Redis source_by_ip for the shared address: 'shared_until_stale'"
got=$(step_run SC_SHARED=device_mismatch 'shared_step')
expect "15: a record that does not hold the second device fails" has "$got" "FAIL 15 Redis source_by_ip for the shared address: 'device_mismatch'"
got=$(step_run SC_ENROLL_CODE=400 'shared_step; echo "heartbeats=$(grep -c "API POST /pilot/heartbeat" "$CMDS")"')
expect "15: an enrollment refusal (400) on the first device fails, no heartbeat sent" bash -c '[[ $1 == *"FAIL 15 enroll device a failed (HTTP '"'"'400'"'"')"* && $1 == *"heartbeats=0"* ]]' _ "$got"
got=$(step_run SC_ENROLL_CODE=402 SC_ENROLL_AT=2 'shared_step; cleanup_created; echo "dev_del=$(wc -l <"$ST/dev_deleted")"')
expect "15: a seat refusal (402) on the second device fails, and the first device is still cleaned up" bash -c '[[ $1 == *"FAIL 15 enroll device b failed (HTTP '"'"'402'"'"')"* && $1 == *"dev_del=1"* ]]' _ "$got"
got=$(step_run SC_IP2=10.9.9.9 'shared_step')
expect "15: devices that did not land on one address fail before Redis is read" has "$got" "FAIL 15 the two devices are not on one address"
got=$(step_run SC_HB_CODE=401 'shared_step')
expect "15: a refused heartbeat fails" has "$got" "FAIL 15 heartbeat of device a: HTTP '401'"
expect "15: device tokens and the enrollment code never reach a log or the output" \
  bash -c '! grep -q "SECRET-DEVICE-TOKEN" "$1" && ! grep -q "SECRET-ADMIN-TOKEN" "$1" && [[ $2 != *SECRET-DEVICE-TOKEN* && $2 != *abcdefgh12345678* ]]' _ "$T/cmds.log" "$got"
got=$(step_run 'shared_step; ls "$WORKDIR"; stat -c %a "$WORKDIR/dev-a.tok"')
expect "15: device token files are 0600" bash -c '[[ $(grep -c "^600$" <<<"$1") == 1 ]]' _ "$got"

# --- step 16: p95 ---
got=$(step_run 'VENDOR=1; latency_step; echo "proxy=$(wc -l <"$ST/proxy") created=$(wc -l <"$ST/created") deleted=$(wc -l <"$ST/deleted")"')
expect "16: 40 requests, p95 reported (informational), 3 rules created and all deleted" \
  bash -c '[[ $1 == *"ok   16 p95 over 40 requests of 2-8 KB with 3 keyword rules: 137 ms (informational"* && $1 == *"proxy=40 created=3 deleted=3"* ]]' _ "$got"
got=$(step_run 'VENDOR=1; SC_LAT_CODE=403; latency_step; echo "deleted=$(wc -l <"$ST/deleted")"')
expect "16: requests the guard refused make the measurement invalid (FAIL), rules still deleted" \
  bash -c '[[ $1 == *"FAIL 16 only 40 of 40 requests measured, 40 refused or failed"* && $1 == *"deleted=3"* ]]' _ "$got"
got=$(step_run SC_CREATE_FAIL=1 'VENDOR=1; latency_step')
expect "16: rules that cannot be loaded fail without any proxy request" bash -c '[[ $1 == *"FAIL 16 could not load 3 keyword rules"* && ! -e $2/proxy ]]' _ "$got" "$FX/st"
sizes=$(python3 - <<'PY'
import json
words = "quarterly roadmap review customer onboarding invoice schedule migration budget planning staffing release notes".split()
for n in (0, 39):
    size = 2048 + (n * 6144) // 39
    text, k = "", n
    while len(text) < size:
        k = (k * 1103515245 + 12345) % 2147483648
        text += words[k % len(words)] + " "
    print(len(json.dumps({"x": text})))
PY
)
got=$(step_run 'VENDOR=0; latency_gated; echo "proxy=$(cat "$ST/proxy" 2>/dev/null | wc -l) created=$(cat "$ST/created" 2>/dev/null | wc -l)"')
expect "16: without the vendor flag: 'skip 16 (needs --with-vendor-request)', no proxy request, no rule created" \
  bash -c '[[ $1 == *"skip 16 (needs --with-vendor-request)"* && $1 == *"proxy=0 created=0"* && $1 == *"SKIP=1"* ]]' _ "$got"
got=$(step_run 'VENDOR=1; latency_gated')
expect "16: with the flag the measured run happens and says the number includes the vendor round trip" \
  bash -c '[[ $1 == *"this number includes the vendor round trip"* && $1 != *"skip 16"* ]]' _ "$got"
expect "16: bodies run from about 2 KB to about 8 KB" bash -c 'a=$(sed -n 1p <<<"$1"); b=$(sed -n 2p <<<"$1"); ((a >= 2048 && a < 2300 && b >= 8192 && b < 8400))' _ "$sizes"

# --- step 14 / 8d: module off, and the edition ---
got=$(step_run 'module_off_checks 14 true')
expect "14: Community with the module off: 409 module_off and modules_available.ai_guard true" \
  bash -c '[[ $1 == *"ok   14 GET /api/v1/ai-guard/tools returns 409 module_off"* && $1 == *"ok   14 /admin/edition modules_available.ai_guard is true"* && $1 == *"PASS=2 FAIL=0"* ]]' _ "$got"
got=$(step_run SC_AVAIL=false 'module_off_checks 8d false')
expect "8d: Lite: 409 module_off and modules_available.ai_guard false" has "$got" "ok   8d /admin/edition modules_available.ai_guard is false"
got=$(step_run SC_AVAIL=false 'module_off_checks 14 true')
expect "14: an edition that says ai_guard is not available fails on Community" has "$got" "FAIL 14 /admin/edition modules_available.ai_guard is 'false' (want true)"
got=$(step_run SC_TOOLS_CODE=200 'module_off_checks 14 true')
expect "14: tools answering 200 with the module off fails" has "$got" "FAIL 14 GET /api/v1/ai-guard/tools: HTTP '200' (want 409 module_off)"

got=$(step_run 'ADMIN_TOK=""; step_8d')
expect "8d: without an admin token file: skip 8d" has "$got" "skip 8d no --admin-token-file"
got=$(step_run 'ADMIN_TOK=""; ORIG_MODULES=dlp LEAVE_ON=0; step_14')
expect "14: without an admin token file: skip 14" has "$got" "skip 14 no --admin-token-file"
got=$(step_run 'ORIG_MODULES=dlp,ai_guard LEAVE_ON=0; step_14; echo "api=$(grep -c "^API" "$CMDS")"')
expect "14: original has ai_guard on: skipped, no API call" bash -c '[[ $1 == *"skip 14 module is not off at the end of this run"* && $1 == *"api=0"* ]]' _ "$got"
got=$(step_run 'ORIG_MODULES=dlp LEAVE_ON=1; step_14; echo "api=$(grep -c "^API" "$CMDS")"')
expect "14: --leave-on: skipped, no API call" bash -c '[[ $1 == *"skip 14 module is not off at the end of this run"* && $1 == *"api=0"* ]]' _ "$got"
got=$(step_run 'ORIG_MODULES=dlp LEAVE_ON=0; step_14')
expect "14: original off, token given: the checks run" has "$got" "ok   14 GET /api/v1/ai-guard/tools returns 409 module_off"

# --- the doctor note, cleanup of a copied .env and the work directory, the token file check, dry-run ---
got=$(
  exec 2>&1; export AMASTAN_IMAGE_TEST_SOURCE_ONLY=1; set --
  # shellcheck source=/dev/null
  source "$HERE/test_ai_guard_image.sh"
  set +e
  vm() { printf 'VM[%s]\n' "$1" >>"$T/envrm.log"; return 0; }
  : >"$T/envrm.log"
  VM_ENV_COPY=/home/test/stack.env WORKDIR=$(mktemp -d "$T/wd.XXXXXX"); wd=$WORKDIR
  ADMIN_TOK=""; STACK_CHANGED=0 GUARD_STOPPED=0
  ( (exit 0); cleanup ); cat "$T/envrm.log"; [[ -d $wd ]] && echo "WORKDIR-LEFT" || echo "WORKDIR-GONE"
)
expect "exit trap removes the copied .env from the VM and the local work directory" bash -c '[[ $1 == *"VM[rm -f -- '"'"'/home/test/stack.env'"'"']"* && $1 == *WORKDIR-GONE* ]]' _ "$got"
printf 'x\n' >"$T/open.tok"; chmod 644 "$T/open.tok"
out=$(bash "$HERE/test_ai_guard_image.sh" --exec-cmd "$T/bin/fakeexec" --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 \
  --admin-token-file "$T/open.tok" --ca-file "$FX/pub.pem" --original-modules dlp 2>&1); rc=$?
expect "a token file readable by group or others stops the run before the VM is contacted" \
  bash -c '[[ $1 -eq 2 && $2 == *"token file is readable by group or others"* && ! -e $3 ]]' _ "$rc" "$out" "$EXEC_LOG.args"
rm -f "$EXEC_LOG".*
out=$(bash "$HERE/test_ai_guard_image.sh" --exec-cmd "$T/bin/fakeexec" --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 \
  --vm-env-copy '/tmp/x/../.env;rm' --original-modules dlp 2>&1); rc=$?
expect "a bad --vm-env-copy path stops the run" bash -c '[[ $1 -eq 2 && $2 == *"bad --vm-env-copy"* ]]' _ "$rc" "$out"
out=$(bash "$HERE/test_ai_guard_image.sh" --mgmt-addr 10.0.2.15 --data-addr 10.0.3.15 --original-modules dlp --dry-run 2>&1)
expect "dry-run lists the Plan 5 steps 10 to 16, 14 and 8d, and the verb" \
  bash -c 'for w in "1b ON uses the product verb" "10 POST /api/v1/ai-guard/drill" "11 POST /chain/checkpoint" "12 /honesty/status" "13 keyword rule" "14 module off" "15 two synthetic devices" "16 p95" "8d Lite"; do [[ $1 == *"$w"* ]] || exit 1; done' _ "$out"
expect "the image script has no wildcard bind and never prints a token or the vendor key flag without the option" \
  bash -c '! grep -nE "0\.0\.0\.0" "$1" && ! grep -nE "echo .*(TOK|token)" "$1"' _ "$HERE/test_ai_guard_image.sh"
((FAILS == 0))

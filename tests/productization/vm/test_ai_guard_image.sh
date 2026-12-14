#!/usr/bin/env bash
# test_ai_guard_image.sh — AI guard image test for a Community (or Lite) image VM built from the branch.
# NOT run in CI or by agents: needs a disposable VM. Never point it at the lab appliance or any
# VM you do not own. Reaches the VM over plain ssh with an identity file YOU pass; it embeds no key,
# password or token and reads secrets only from files you name (never echoed, never on a command line).
# Transport: every VM command goes through one function, vm(): ssh by default, or --exec-cmd CMD for a
# VM without ssh (e.g. a disposable test VM's root debug shell on a serial socket): CMD's words, then
# the command words; stdin passed through and the exit status kept, like ssh. Steps 5 and 7b use the
# proxy http://<data-addr>:80 unless --proxy names another URL (a VM behind a port forward).
# State handling: at start it reads the VM's AMASTAN_COMMUNITY_MODULES from /etc/amastan/runtime.env
# (the EnvironmentFile of amastan-stack.service; only that one key is extracted, nothing else is read
# or printed; a missing file or key means "no override" = empty). If the value cannot be read the
# script stops before changing anything, unless --original-modules is given. Steps only ADD or REMOVE
# ai_guard in that CSV, never replace the list. It also stops/starts the guard.
# An EMPTY original means "the pack defaults" (Setup never writes the key), and an explicit list
# replaces those defaults, so the base list is then the pack's resolved default list, computed ON THE
# VM with the product's own resolver (scripts/appliance/resolve_modules.py --layout lite --pack
# community, the same flags lib-modules.sh passes); it is printed once. "none" stays "explicitly none".
# If the resolver cannot be run the script stops before changing anything. The restore value is still
# the exact original string. If no ai-guard container existed at the start and one is still there after
# the restore and step 9's checks, the test removes it (amastan-stack-up should already have, R47c).
# Changing modules (R38) goes the way Setup does it, because amastan-stack-up runs the stored
# SWG_COMPOSE_CMD as is and the Envoy config is rendered only by stack-prepare (R11). On the VM, as
# root (sudo -n), one helper script (REMOTE_STACK below, sent on ssh stdin) does this:
#   1. once, before the first change: copies runtime.env byte for byte to a root-only (0600) backup
#      next to it, /etc/amastan/runtime.env.ai-guard-test.<epoch>.<pid> (+ .meta: mode and owner);
#   2. computes SWG_COMPOSE_CMD with the product's own amastan_community_compose_argv, sourced from
#      the repo dir on the VM with the same environment Setup apply uses (stackenv/compose.go: SKU
#      file config/sku/community.env, AMASTAN_COMMUNITY_PACK=community, ADMIN_UI_SCHEME from
#      runtime.env, AMASTAN_ADMIN_UI_SCHEME_DEFAULT=http, AMASTAN_COMMUNITY_MODULES=<csv>), checks it
#      the way ValidateComposeCmd does, and takes SWG_MODULES_ENABLED from the same run;
#   3. rewrites exactly three keys of runtime.env (SWG_COMPOSE_CMD, SWG_MODULES_ENABLED,
#      AMASTAN_COMMUNITY_MODULES; the last two are removed for "no override"), single-quoted like
#      amastan-priv runtime-set; every other line is kept; mode and owner are kept;
#   4. systemctl restart amastan-stack, then waits until the unit is active and no container of the
#      project is starting or unhealthy. The generated Envoy files (config/generated/
#      envoy-standard.yaml, wasm_plugin_config.json) are KEPT (R52): the product's own freshness check
#      (prep_envoy_fresh) must see the module change and re-render, as on a customer box.
# The helper prints status words only: never a runtime.env value. Step 1c checks the switch on:
# the rendered wasm_plugin_config.json on the VM says ai_guard.enabled true (only that word leaves the
# VM, never the file: it holds the classify JWT) and envoy-a is a new container created after the
# switch. Step 9 restores the original modules (below) and checks the mirror: enabled false, envoy-a
# recreated, no ai-guard container (skipped when the original list has ai_guard on).
# Plan 5 (Task 18) steps, driven through the sidecar Admin API on the VM (127.0.0.1:8010, admin bearer
# token file, header on ssh stdin, never argv): 1b switches ON with the product verb `amastan modules on
# ai_guard --yes` (as root through the same vm() path as every other root command here: `sudo -n`; the
# verb is not reachable over ssh on a shipped box, console menu 5 is, and the harness only shows the
# console as a screenshot, so the menu-5 text is not asserted), 9 switches OFF with `amastan modules off
# ai_guard --yes` and then restores byte for byte, 10 the leak drill and its signed report, 11 the event
# record checkpoint, 12 the doctor rows, 13 a keyword rule enforced through the proxy, 14 / 8d the module
# off answers, 15 a shared address mark in Redis, 16 p95 latency with 3 keyword rules (informational).
# Steps that would send a request that is NOT blocked to the vendor (13a, 16) run only with
# --with-vendor-request. Test tokens are read only from 0600 files; nothing created (keyword rules,
# devices, enrollment code) outlives the run (exit trap), and a .env the operator copied to the VM
# (--vm-env-copy) is removed at exit.
# Restore: put the backup back byte for byte (mode and owner too, then compare), remove the backup and
# restart the same way, then report "restore ok" or "restore failed (exit N)". Step 9 does it at the
# end of a run; an EXIT trap (also on error or Ctrl-C) restarts a guard the script stopped and does it
# if it has not happened yet. With --leave-on the module is left ON
# and the backup is kept (its path is printed). Safe to re-run.
set -euo pipefail

PROG=$(basename "$0")
ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
usage() {
  cat <<USAGE
Usage: $PROG (--ssh-target USER@HOST | --exec-cmd CMD) --mgmt-addr IP --data-addr IP [options]

Required (or env in brackets):
  --ssh-target T       ssh target of the VM management address        [AMASTAN_VM_SSH]
  --mgmt-addr IP       management address                              [SWG_MGMT_IP]
  --data-addr IP       data address (the proxy listens here)           [SWG_DATA_IP]
Options:
  --ssh-key FILE       ssh identity file                               [AMASTAN_VM_SSH_KEY]
  --exec-cmd CMD       run VM commands as CMD's words + the command words instead of ssh;
                       CMD must pass stdin through and keep the exit status    [AMASTAN_VM_EXEC]
  --proxy URL          proxy for steps 5 and 7b (default http://<data-addr>:80) [AMASTAN_TEST_PROXY]
  --repo-dir DIR       repo/stack dir on the VM (default /opt/amastan) [AMASTAN_VM_REPO]
  --guard-image-tar F  local tar of amastan/ai-guard to side-load      [AMASTAN_GUARD_IMAGE_TAR]
  --admin-token-file F local file with an admin bearer token           [AMASTAN_ADMIN_TOKEN_FILE]
  --internal-token-file F  local file with the AI guard internal token (Lite step 8) [AMASTAN_INTERNAL_TOKEN_FILE]
  --ca-file F          local appliance CA certificate (PEM)            [AMASTAN_CA_FILE]
  --original-modules C original AMASTAN_COMMUNITY_MODULES csv; skips reading it from the VM (use "" for none)
  --vm-env-copy PATH   a .env you copied to the VM for this test; removed from the VM at exit
  --leave-on           do not restore the original modules on exit; leave ai_guard on
  --lite               run only step 8 (VM is a Lite image)
  --with-vendor-request  run step 7's one request that reaches the vendor [AMASTAN_TEST_VENDOR_REQUEST=1]
                       (default: skipped; it sends a made-up key and no data to api.openai.com)
  --dry-run            print the steps and exit; touches nothing
  -h, --help           this text
USAGE
}

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 2; }
PASS=0; FAIL=0; SKIP=0
ok()   { PASS=$((PASS+1)); printf 'ok   %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$*"; }
skip() { SKIP=$((SKIP+1)); printf 'skip %s\n' "$*"; }

SSH_TARGET=${AMASTAN_VM_SSH:-}; MGMT=${SWG_MGMT_IP:-}; DATA=${SWG_DATA_IP:-}
SSH_KEY=${AMASTAN_VM_SSH_KEY:-}; REPO=${AMASTAN_VM_REPO:-/opt/amastan}
GUARD_TAR=${AMASTAN_GUARD_IMAGE_TAR:-}; ADMIN_TOK=${AMASTAN_ADMIN_TOKEN_FILE:-}
INT_TOK=${AMASTAN_INTERNAL_TOKEN_FILE:-}; CA_FILE=${AMASTAN_CA_FILE:-}
EXEC_CMD=${AMASTAN_VM_EXEC:-}; PROXY_URL=${AMASTAN_TEST_PROXY:-}
VM_ENV_COPY=${AMASTAN_VM_ENV_COPY:-}
LITE=0; VENDOR=0; DRY=0; LEAVE_ON=0; ORIG_MODULES="${AMASTAN_ORIGINAL_MODULES:-}"; ORIG_SET=0
[[ -n ${AMASTAN_ORIGINAL_MODULES+x} ]] && ORIG_SET=1
[[ ${AMASTAN_TEST_VENDOR_REQUEST:-} == 1 ]] && VENDOR=1

while (($#)); do
  case $1 in
    --ssh-target) SSH_TARGET=${2:?}; shift 2 ;;
    --mgmt-addr) MGMT=${2:?}; shift 2 ;;
    --data-addr) DATA=${2:?}; shift 2 ;;
    --ssh-key) SSH_KEY=${2:?}; shift 2 ;;
    --exec-cmd) EXEC_CMD=${2:?}; shift 2 ;;
    --proxy) PROXY_URL=${2:?}; shift 2 ;;
    --repo-dir) REPO=${2:?}; shift 2 ;;
    --guard-image-tar) GUARD_TAR=${2:?}; shift 2 ;;
    --admin-token-file) ADMIN_TOK=${2:?}; shift 2 ;;
    --internal-token-file) INT_TOK=${2:?}; shift 2 ;;
    --ca-file) CA_FILE=${2:?}; shift 2 ;;
    --original-modules) ORIG_MODULES=${2?}; ORIG_SET=1; shift 2 ;;
    --vm-env-copy) VM_ENV_COPY=${2:?}; shift 2 ;;
    --leave-on) LEAVE_ON=1; shift ;;
    --lite) LITE=1; shift ;;
    --with-vendor-request) VENDOR=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

csv_without() { # csv_without CSV ITEM: remove ITEM, keep order; "none" counts as empty
  local out="" t IFS=,
  for t in $1; do [[ -z $t || $t == none || $t == "$2" ]] || out+="${out:+,}$t"; done
  printf '%s' "$out"
}
csv_with() { # csv_with CSV ITEM: add ITEM once at the end, keep order, deduplicate
  local out="" t seen=0 IFS=,
  for t in $1; do
    [[ -z $t || $t == none ]] && continue
    [[ $t == "$2" ]] && { ((seen)) && continue; seen=1; }
    out+="${out:+,}$t"
  done
  ((seen)) || out+="${out:+,}$2"
  printf '%s' "$out"
}

BASE_MODULES=""
resolve_default_modules() { # the pack's default module list, from the VM's own resolver; dies on failure
  local out list
  out=$(vm "cd '$REPO' && python3 scripts/appliance/resolve_modules.py --layout lite --pack community --modules '' --format json" 2>/dev/null) \
    || die "cannot resolve the pack default modules on the VM (resolve_modules.py failed); nothing changed (pass --original-modules to override)"
  list=$(printf '%s' "$out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(",".join(m for m in d["enabled_ids"] if m != "core"))' 2>/dev/null) \
    || die "resolver output unreadable; nothing changed"
  [[ $list =~ ^[a-z0-9_,-]*$ ]] || die "resolver returned unexpected characters; nothing changed"
  printf '%s' "$list"
}
compute_base_modules() { # BASE_MODULES := original, or the pack defaults when the original is empty
  if [[ -z $ORIG_MODULES ]]; then
    BASE_MODULES=$(resolve_default_modules) || exit 2
    printf 'original modules empty: base = pack defaults resolved on the VM: %s\n' "${BASE_MODULES:-<none>}"
  else
    BASE_MODULES=$ORIG_MODULES
  fi
}

ENV_FILE=/etc/amastan/runtime.env
read_original_modules() { # sets ORIG_MODULES from the VM, or dies before anything is changed
  local raw msg="cannot read original modules"
  vm "sudo -n true" >/dev/null 2>&1 || die "$msg: sudo is not usable on the VM; nothing changed (pass --original-modules to override)"
  # Only this one key is extracted; the file may hold other values and is never printed.
  # sed's own status is the command's status (no pipe), so a failure cannot look like "absent".
  raw=$(vm "if sudo -n test -e $ENV_FILE; then sudo -n sed -n 's/^AMASTAN_COMMUNITY_MODULES=//p' $ENV_FILE; elif sudo -n test ! -e $ENV_FILE; then :; else exit 1; fi" 2>/dev/null) \
    || die "$msg: reading $ENV_FILE failed; nothing changed (pass --original-modules to override)"
  raw=$(printf '%s\n' "$raw" | tail -n 1)
  raw=${raw%$'\r'}
  raw=${raw#"${raw%%[![:space:]]*}"}; raw=${raw%"${raw##*[![:space:]]}"}
  case $raw in \"*\") raw=${raw:1:${#raw}-2} ;; \'*\') raw=${raw:1:${#raw}-2} ;; esac
  raw=${raw#"${raw%%[![:space:]]*}"}; raw=${raw%"${raw##*[![:space:]]}"}
  [[ $raw =~ ^[a-z0-9_,-]*$ ]] || die "$msg: value has unexpected characters; nothing changed (pass --original-modules to override)"
  ORIG_MODULES=$raw
}

# The helper the VM runs as root: bash -s -- MODE CSV REPO BACKUP, MODE switch|restore. The
# AMASTAN_TEST_* overrides exist only for the local stub test (sudo does not pass them).
REMOTE_STACK=$(cat <<'REMOTE'
set -euo pipefail
umask 077
mode=$1 csv=$2 repo=$3 bk=$4
env_file=${AMASTAN_TEST_RUNTIME_ENV:-/etc/amastan/runtime.env}
systemctl_cmd=${AMASTAN_TEST_SYSTEMCTL:-systemctl}
docker_cmd=${AMASTAN_TEST_DOCKER:-docker}
wait_s=${AMASTAN_TEST_WAIT_S:-900}
keys='SWG_COMPOSE_CMD|SWG_MODULES_ENABLED|AMASTAN_COMMUNITY_MODULES'
say() { printf 'vm: %s\n' "$*" >&2; }
die() { printf 'vm: %s\n' "$*" >&2; exit 1; }
[[ $mode == switch || $mode == restore ]] || die "bad mode"
[[ $csv =~ ^[a-z0-9_,-]*$ ]] || die "bad module list"
[[ $bk == "$env_file".ai-guard-test.* && $bk != *..* && $bk != *[[:space:]]* ]] || die "bad backup path"
[[ -d $repo && -f $repo/scripts/release/lib-community-compose.sh ]] || die "repo dir lacks scripts/release/lib-community-compose.sh"

key_value() { # the unquoted value of one key (last line wins); never printed
  local raw
  raw=$(sed -n "s/^$1=//p" "$env_file" | tail -n 1)
  raw=${raw%$'\r'}
  case $raw in \'*\') raw=${raw:1:${#raw}-2} ;; \"*\") raw=${raw:1:${#raw}-2} ;; esac
  printf '%s' "$raw"
}

restart_and_wait() { # the generated Envoy files stay: stack-prepare decides whether to re-render (R52)
  local proj
  say "restarting amastan-stack"
  "$systemctl_cmd" restart amastan-stack || die "systemctl restart amastan-stack failed"
  proj=$(key_value SWG_COMPOSE_CMD | awk '{for (i = 1; i < NF; i++) if ($i == "-p") { print $(i + 1); exit }}')
  [[ $proj =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "no compose project in SWG_COMPOSE_CMD"
  local end=$((SECONDS + wait_s)) waiting
  while :; do
    waiting=$("$docker_cmd" ps -a --filter "label=com.docker.compose.project=$proj" --format '{{.Status}}' |
      grep -cE 'starting|unhealthy|Restarting' || true)
    if "$systemctl_cmd" is-active --quiet amastan-stack && [[ $waiting == 0 ]]; then break; fi
    ((SECONDS < end)) || die "stack not healthy after ${wait_s} s ($waiting containers starting or unhealthy)"
    sleep 5
  done
  say "amastan-stack active, project $proj healthy"
}

if [[ $mode == restore ]]; then
  [[ -f $bk && -f $bk.meta ]] || die "no backup at $bk"
  read -r m u g <"$bk.meta"
  [[ $m =~ ^[0-7]{3,4}$ && $u =~ ^[0-9]+$ && $g =~ ^[0-9]+$ ]] || die "backup metadata unreadable"
  tmp=$(mktemp "$(dirname "$env_file")/.runtime.env.XXXXXX")
  cp "$bk" "$tmp" && chmod "$m" "$tmp" && chown "$u:$g" "$tmp" && mv -f "$tmp" "$env_file" ||
    { rm -f "$tmp"; die "could not put the backup back"; }
  cmp -s "$bk" "$env_file" || die "restored runtime.env differs from the backup (backup kept)"
  rm -f "$bk" "$bk.meta"
  say "runtime.env restored byte for byte; backup removed"
  restart_and_wait
  exit 0
fi

# switch: back up once, compute, rewrite three keys, re-render on restart
[[ -f $env_file ]] || die "runtime.env missing: complete Setup first"
if [[ ! -e $bk ]]; then
  stat -c '%a %u %g' "$env_file" >"$bk.meta"
  cp "$env_file" "$bk" && chmod 0600 "$bk" "$bk.meta"
  cmp -s "$env_file" "$bk" || die "backup differs from runtime.env"
  say "runtime.env backed up (root-only)"
fi
scheme=$(key_value ADMIN_UI_SCHEME)
[[ -z $scheme || $scheme == http || $scheme == https ]] || die "ADMIN_UI_SCHEME is neither http nor https"
out=$(cd "$repo" && env AMASTAN_COMMUNITY_SKU_FILE="$repo/config/sku/community.env" AMASTAN_COMMUNITY_PACK=community \
  ADMIN_UI_SCHEME="${scheme:-http}" AMASTAN_ADMIN_UI_SCHEME_DEFAULT=http AMASTAN_COMMUNITY_MODULES="$csv" \
  bash -c 'source scripts/release/lib-community-compose.sh && amastan_community_compose_argv && printf "\n%s\n" "${SWG_MODULES_ENABLED:-}"' 2>/dev/null) ||
  die "amastan_community_compose_argv failed for modules '$csv' (runtime.env unchanged)"
cmd=$(printf '%s\n' "$out" | sed -n 1p)
enabled=$(printf '%s\n' "$out" | sed -n 2p)
# ValidateComposeCmd: docker compose, then only -p NAME / -f FILE (present, no ..) / --profile NAME
read -r -a t <<<"$cmd"
[[ ${t[0]:-} == docker && ${t[1]:-} == compose && $cmd != *"'"* ]] || die "computed compose command is not 'docker compose ...'"
for ((i = 2; i < ${#t[@]}; i += 2)); do
  case ${t[i]} in
    -p|--profile) [[ -n ${t[i+1]:-} ]] || die "compose command: ${t[i]} needs a value" ;;
    -f) [[ -n ${t[i+1]:-} && ${t[i+1]} != *..* && -f $repo/${t[i+1]} ]] || die "compose command: missing compose file ${t[i+1]:-}" ;;
    *) die "compose command: unexpected token ${t[i]}" ;;
  esac
done
[[ $enabled =~ ^[a-z0-9_,-]*$ ]] || die "bad SWG_MODULES_ENABLED from the resolver"
# The lib falls back to the pack defaults when the resolver refuses the list (unknown module):
# every requested module must be in the resolved list, or nothing is changed.
IFS=, read -r -a want <<<"$csv"
for m in "${want[@]}"; do
  [[ -z $m || ,$enabled, == *,"$m",* ]] || die "module '$m' not in the resolved list (unknown, or not on this pack); runtime.env unchanged"
done
if [[ ,$csv, == *,ai_guard,* ]]; then
  [[ $cmd == *" -f compose/community/appliance-ai-guard.yml"* && $cmd == *" --profile mod-ai-guard"* && ,$enabled, == *,ai_guard,* ]] ||
    die "ai_guard requested but the computed command or module list lacks it (pack not community?)"
fi
tmp=$(mktemp "$(dirname "$env_file")/.runtime.env.XXXXXX")
rc=0; grep -vE "^($keys)=" "$env_file" >"$tmp" || rc=$?
((rc <= 1)) || { rm -f "$tmp"; die "could not read runtime.env"; }
printf "SWG_COMPOSE_CMD='%s'\n" "$cmd" >>"$tmp"
if [[ -n $csv ]]; then
  printf "AMASTAN_COMMUNITY_MODULES='%s'\nSWG_MODULES_ENABLED='%s'\n" "$csv" "$enabled" >>"$tmp"
fi
chmod --reference="$env_file" "$tmp" && chown --reference="$env_file" "$tmp" && mv -f "$tmp" "$env_file" ||
  { rm -f "$tmp"; die "could not write runtime.env"; }
say "runtime.env: SWG_COMPOSE_CMD, SWG_MODULES_ENABLED, AMASTAN_COMMUNITY_MODULES set for modules '${csv:-<none>}'"
restart_and_wait
REMOTE
)
BACKUP="$ENV_FILE.ai-guard-test.$(date +%s).$$"

remote_stack() { # remote_stack switch|restore CSV: run REMOTE_STACK on the VM as root
  [[ $2 =~ ^[a-z0-9_,-]*$ ]] || { printf '%s: bad module list\n' "$PROG" >&2; return 2; }
  vm "sudo -n bash -s -- '$1' '$2' '$REPO' '$BACKUP'" <<<"$REMOTE_STACK"
}
restart_stack() { remote_stack switch "$1"; }   # restart_stack MODULES

ORIG_NO_GUARD=0
detect_original_guard() { # ORIG_NO_GUARD=1 only when docker answered and listed no ai-guard container (running or not)
  local out
  if out=$(vm "docker ps -a --filter name=ai-guard --format '{{.Names}}'" 2>/dev/null) && [[ -z $out ]]; then ORIG_NO_GUARD=1; fi
  return 0
}
remove_created_guard() { # after a successful restore: drop an ai-guard container the test created, if
  local name                # one is STILL there (amastan-stack-up removes it itself, R47c). Looks again
  name=$(find_guard)        # rather than trusting the old GUARD name; says what it found; always 0 (M2).
  if [[ -z $name ]]; then
    printf '%s: no ai-guard container left after the restore; nothing to remove\n' "$PROG" >&2
    return 0
  fi
  if [[ ! $name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
    printf '%s: found an ai-guard container with an unexpected name after the restore; left it\n' "$PROG" >&2
    return 0
  fi
  if vm "docker rm -f '$name'" >/dev/null 2>&1; then
    printf '%s: found ai-guard container %s after the restore; removed it (created by the test)\n' "$PROG" "$name" >&2
  else
    printf '%s: found ai-guard container %s after the restore; could not remove it\n' "$PROG" "$name" >&2
  fi
  return 0
}
find_guard() { vm "docker ps -a --filter name=ai-guard --format '{{.Names}}' | head -1" 2>/dev/null || true; }

restore_stack() { # put the original runtime.env back and restart the stack the product way; one try
  local r=0
  printf '%s: restoring runtime.env from the backup (modules "%s")\n' "$PROG" "$ORIG_MODULES" >&2
  remote_stack restore "" || r=$?
  if ((r == 0)); then printf '%s: restore ok\n' "$PROG" >&2
  else printf '%s: restore failed (exit %d)\n' "$PROG" "$r" >&2; fi
  STACK_CHANGED=0
  return "$r"
}

# ---- toggle checks (R52): what the product did on a module switch, read on the VM ----
PROJECT=amastan-community   # the Community compose project (lib-community-compose.sh: -p amastan-community)
# Read-only probes the VM runs as root: bash -s -- MODE REPO PROJECT. Only these words leave the VM:
#   now             the VM clock, epoch s
#   rendered-guard  ai_guard.enabled in config/generated/wasm_plugin_config.json: true | false | missing
#                   | unreadable (the file also holds the classify JWT; it is never printed)
#   envoy           "<id> <created, epoch s>" of the project's envoy-a container ("none 0" if absent)
#   guards          names of the project's ai-guard containers, running or not
#   networks        the project's <project>_ai-guard network if it exists
#   volumes         the project's <project>_ai-guard-sock volume if it exists
#   settled         "settled" once the unit is active and nothing is starting/unhealthy, or "timeout"
# AMASTAN_TEST_* exist only for the local stub test (sudo does not pass them).
REMOTE_PROBE=$(cat <<'PROBE'
set -euo pipefail
mode=$1 repo=$2 project=$3
docker_cmd=${AMASTAN_TEST_DOCKER:-docker}
systemctl_cmd=${AMASTAN_TEST_SYSTEMCTL:-systemctl}
gen=${AMASTAN_TEST_GENERATED_DIR:-$repo/config/generated}
[[ $project =~ ^[a-z0-9][a-z0-9_-]*$ ]] || { echo "bad project" >&2; exit 2; }
case $mode in
  now) date -u +%s ;;
  rendered-guard)
    python3 -I - "$gen/wasm_plugin_config.json" <<'PY'
import json, sys
try:
    guard = json.load(open(sys.argv[1], encoding="utf-8")).get("ai_guard")
except FileNotFoundError:
    print("missing")
    raise SystemExit(0)
except Exception:
    print("unreadable")
    raise SystemExit(0)
print("true" if isinstance(guard, dict) and guard.get("enabled") is True else "false")
PY
    ;;
  envoy)
    id=$("$docker_cmd" ps -aq --no-trunc --filter "label=com.docker.compose.project=$project" \
      --filter label=com.docker.compose.service=envoy-a | head -n 1)
    [[ $id =~ ^[0-9a-f]+$ ]] || { echo "none 0"; exit 0; }
    created=$("$docker_cmd" inspect -f '{{.Created}}' "$id")
    printf '%s %s\n' "$id" "$(date -u -d "$created" +%s)" ;;
  guards)
    "$docker_cmd" ps -a --filter "label=com.docker.compose.project=$project" \
      --filter label=com.docker.compose.service=ai-guard --format '{{.Names}}' ;;
  networks)  # the project's ai-guard network (compose: <project>_ai-guard)
    "$docker_cmd" network ls --format '{{.Name}}' | grep -Fx "${project}_ai-guard" || true ;;
  volumes)   # the project's ai-guard-sock volume
    "$docker_cmd" volume ls --format '{{.Name}}' | grep -Fx "${project}_ai-guard-sock" || true ;;
  settled)   # after the product's own stack-restart: unit active, no container starting or unhealthy
    end=$((SECONDS + ${AMASTAN_TEST_WAIT_S:-900}))
    while :; do
      waiting=$("$docker_cmd" ps -a --filter "label=com.docker.compose.project=$project" --format '{{.Status}}' |
        grep -cE 'starting|unhealthy|Restarting' || true)
      if "$systemctl_cmd" is-active --quiet amastan-stack && [[ $waiting == 0 ]]; then echo settled; exit 0; fi
      ((SECONDS < end)) || { echo timeout; exit 0; }
      sleep "${AMASTAN_TEST_POLL_S:-5}"
    done ;;
  *) echo "bad mode" >&2; exit 2 ;;
esac
PROBE
)
vm_probe() { vm "sudo -n bash -s -- '$1' '$REPO' '$PROJECT'" <<<"$REMOTE_PROBE" 2>/dev/null; }

check_switched() { # check_switched STEP WANT(true|false) ENVOY_BEFORE("<id> <epoch>") MARK(VM epoch at the switch);
                   # no usable ENVOY_BEFORE id or MARK = no evidence: "envoy-a recreated" FAILs
  local step=$1 want=$2 before=$3 mark=$4 got now id created guards nets vols
  got=$(vm_probe rendered-guard) || got="<probe failed>"
  if [[ $got == "$want" ]]; then ok "$step rendered wasm_plugin_config.json: ai_guard.enabled $want"
  else bad "$step rendered ai_guard.enabled is '$got' (want $want)"; fi
  now=$(vm_probe envoy) || now="none 0"
  id=${now%% *} created=${now##* }
  # Recreated needs evidence from before the switch: the VM clock mark and the old envoy-a id (M3).
  if [[ ! ${before%% *} =~ ^[0-9a-f]+$ || ! $mark =~ ^[1-9][0-9]*$ ]]; then
    bad "$step envoy-a recreated: no pre-switch evidence (VM clock '${mark:0:16}', envoy-a before '${before:0:16}')"
  elif [[ $id =~ ^[0-9a-f]+$ && $id != "${before%% *}" && $created =~ ^[0-9]+$ ]] && ((created >= mark)); then
    ok "$step envoy-a recreated by the switch"
  else
    bad "$step envoy-a not recreated by the switch (before ${before:0:12}, now ${id:0:12} created $created, switch at $mark)"
  fi
  if [[ $want == false ]]; then
    guards=$(vm_probe guards) || guards="<probe failed>"
    if [[ -z $guards ]]; then ok "$step no ai-guard container left"
    else bad "$step ai-guard container left: $(printf '%s' "$guards" | tr '\n' ' ')"; fi
    nets=$(vm_probe networks) || nets="<probe failed>"
    if [[ -z $nets ]]; then ok "$step no ai-guard network left"
    else bad "$step ai-guard network left: $(printf '%s' "$nets" | tr '\n' ' ')"; fi
    vols=$(vm_probe volumes) || vols="<probe failed>"
    if [[ -z $vols ]]; then ok "$step no ai-guard-sock volume left"
    else bad "$step ai-guard-sock volume left: $(printf '%s' "$vols" | tr '\n' ' ')"; fi
  fi
}

modules_switch() { # modules_switch on|off: the product verb, as root, then wait for the restart it starts
  local r=0 st
  vm "sudo -n amastan modules $1 ai_guard --yes" >/dev/null 2>&1 || r=$?
  if ((r != 0)); then printf '%s: amastan modules %s ai_guard failed (exit %d)\n' "$PROG" "$1" "$r" >&2; return "$r"; fi
  st=$(vm_probe settled) || st="<probe failed>"
  if [[ $st != settled ]]; then printf '%s: stack not settled after amastan modules %s ai_guard (%s)\n' "$PROG" "$1" "${st:0:20}" >&2; return 1; fi
}

restore_and_mirror() { # step 9: switch OFF with the product verb and check the module-off side (R52), then
  local mark before r=0   # put runtime.env back byte for byte
  if [[ ,$ORIG_MODULES, == *,ai_guard,* ]]; then
    skip "9 original modules have ai_guard on: no module-off checks"
  else
    mark=$(vm_probe now) || mark="<probe failed>"
    before=$(vm_probe envoy) || before="<probe failed>"
    if modules_switch off; then check_switched 9 false "$before" "$mark"
    else bad "9 amastan modules off ai_guard failed"; fi
  fi
  restore_stack || r=$?
  if ((r != 0)); then bad "9 restore failed (exit $r)"; return 0; fi
  # After the checks, so the product's own removal (R47c) is what step 9 saw.
  if ((ORIG_NO_GUARD)); then remove_created_guard || true; fi
}

# ---- exit trap: never leave the VM stopped or switched without saying so ----
GUARD_STOPPED=0; STACK_CHANGED=0
CLEAN_RULES=(); CLEAN_DEVICES=(); CLEAN_CODES=(); WORKDIR=""
cleanup() {
  local rc=$?
  trap - EXIT; set +e
  if ((GUARD_STOPPED)); then vm "docker start '$GUARD'" >/dev/null 2>&1; fi
  if [[ -n ${ADMIN_TOK:-} ]]; then cleanup_created; fi     # rules, devices, enrollment code made by this run
  if [[ -n ${VM_ENV_COPY:-} ]]; then vm "rm -f -- '$VM_ENV_COPY'" >/dev/null 2>&1; fi
  if [[ -n ${WORKDIR:-} ]]; then rm -rf -- "$WORKDIR"; fi
  if ((STACK_CHANGED && !LEAVE_ON)); then
    if restore_stack; then
      if ((ORIG_NO_GUARD)); then remove_created_guard; fi
    else
      [[ $rc -ne 0 ]] || rc=3
    fi
  elif ((STACK_CHANGED)); then
    printf '%s: --leave-on: ai_guard left on; original runtime.env kept at %s (root-only)\n' "$PROG" "$BACKUP" >&2
  fi
  exit "$rc"
}

# ---- transport: every VM command goes through vm() ----
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
[[ -n $SSH_KEY ]] && SSH_OPTS+=(-i "$SSH_KEY" -o IdentitiesOnly=yes)
EXEC_ARGV=()
[[ -n $EXEC_CMD ]] && read -r -a EXEC_ARGV <<<"$EXEC_CMD"
vm() { # vm WORD...: like ssh TARGET WORD... (stdin passed through, exit status kept)
  if ((${#EXEC_ARGV[@]})); then "${EXEC_ARGV[@]}" "$@"; else ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "$@"; fi
}
side_load_guard() { vm "docker load" <"$GUARD_TAR"; }

# Secrets go over the transport's stdin, never argv; stderr discarded so nothing secret can surface.
vm_api_as() { # vm_api_as HEADER TOKEN_FILE METHOD PATH [curl-args...]; prints "<body>\n<code>"
  local hdr=$1 tf=$2 method=$3 path=$4; shift 4
  { printf '%s %s\n' "$hdr" "$(cat "$tf")"; } 2>/dev/null |
    vm "curl -s -o - -w '\n%{http_code}' -X $method -H @- 'http://127.0.0.1:8010$path' $*" 2>/dev/null
}
vm_api() { vm_api_as "Authorization: Bearer" "$@"; }            # admin bearer token: /api/v1/*
vm_internal_api() { vm_api_as "X-SWG-Internal-Token:" "$@"; }   # what ai_pack/internal_routes.py reads

# Step 3b: the doctor rows turn ok once the guard's first heartbeat (and self-check) reached the
# sidecar, which may still be restarting when the guard starts: poll, do not look once (R47e).
ROWS_WAIT_S=120 ROWS_POLL_S=5
guard_rows() { # guard_rows TOKEN_FILE: "<ai_guard_health> <ai_guard_isolation>" from /honesty/status
  local out
  out=$(vm_api "$1" GET /api/v1/honesty/status) || true
  printf '%s' "$out" | sed '$d' | python3 -c '
import json,sys
d=json.load(sys.stdin); r={s["id"]:s["status"] for s in d["sensors"]}
print(r.get("ai_guard_health"), r.get("ai_guard_isolation"))' 2>/dev/null || true
}
wait_guard_rows() { # wait_guard_rows TOKEN_FILE: every ROWS_POLL_S s for up to ROWS_WAIT_S s until both
  local rows i tries=$((ROWS_WAIT_S / ROWS_POLL_S))   # rows are ok; prints the last rows, 0 if ok
  for ((i = 0; ; i++)); do
    rows=$(guard_rows "$1")
    [[ $rows == "ok ok" ]] && break
    ((i < tries)) || break
    sleep "$ROWS_POLL_S"
  done
  printf '%s' "$rows"
  [[ $rows == "ok ok" ]]
}

lite_policy_check() { # step 8a: the Lite gate answers 409 module_off to the guard's own token
  local out code
  out=$(vm_internal_api "$INT_TOK" GET /internal/ai-guard/policy) || true
  code=$(printf '%s' "$out" | tail -n1)
  if [[ $code == 409 ]] && printf '%s' "$out" | sed '$d' | grep -q module_off; then
    ok "8a Lite: /internal/ai-guard/policy returns 409 module_off"
  else bad "8a Lite: policy returned '$code' (want 409 with module_off)"; fi
}

# ---- Plan 5 helpers (steps 10-16, 8d, 14). Only the Admin API on the VM; tokens come from 0600 files. ----
a_code() { printf '%s' "$1" | tail -n1; }
a_body() { printf '%s' "$1" | sed '$d'; }
jget() { # jget EXPR: JSON on stdin, EXPR a python expression on d (fixed text written here); "" on any error
  python3 -c '
import json, sys
try:
    d = json.load(sys.stdin); v = eval(sys.argv[1])
    print("" if v is None else (str(v).lower() if isinstance(v, bool) else v))
except Exception:
    pass' "$1" 2>/dev/null || true
}
vm_open_api() { # vm_open_api METHOD PATH [curl-args...]: no auth header (pilot enroll); prints "<body>\n<code>"
  local method=$1 path=$2; shift 2
  vm "curl -s -o - -w '\\n%{http_code}' -X $method 'http://127.0.0.1:8010$path' $*" </dev/null 2>/dev/null
}
vm_api_file() { # vm_api_file TOKEN_FILE PATH OUT: binary-safe GET (base64 on the VM), exact bytes into OUT
  local tf=$1 path=$2 out=$3 b64
  b64=$({ printf 'Authorization: Bearer %s\n' "$(cat "$tf")"; } 2>/dev/null |
    vm "curl -sf -H @- 'http://127.0.0.1:8010$path' | base64 -w0" 2>/dev/null) || return 1
  [[ -n $b64 ]] || return 1
  printf '%s' "$b64" | base64 -d >"$out" 2>/dev/null && [[ -s $out ]]
}
JSON_HDR="-H 'Content-Type: application/json'"
sig_ok() { openssl pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1; } # KEY FILE SIG
fetch_box_key() { [[ -s $WORKDIR/box-public-key.pem ]] || vm_api_file "$ADMIN_TOK" /api/v1/ai-guard/proof/public-key.pem "$WORKDIR/box-public-key.pem"; }

# Doctor rows (step 12): "<id>=<status> ..." for the ids asked, polled like step 3b.
sensor_rows() { # sensor_rows TOKEN_FILE ID...
  local tf=$1 out; shift
  out=$(vm_api "$tf" GET /api/v1/honesty/status) || true
  printf '%s' "$out" | sed '$d' | python3 -c '
import json, sys
d = json.load(sys.stdin); r = {s["id"]: s["status"] for s in d["sensors"]}
print(" ".join("%s=%s" % (i, r.get(i)) for i in sys.argv[1:]))' "$@" 2>/dev/null || true
}
rows_all_ok() { local t; [[ -n $1 ]] || return 1; for t in $1; do [[ $t == *=ok ]] || return 1; done; }
wait_rows_ok() { # wait_rows_ok TOKEN_FILE ID...: until every row is ok (ROWS_WAIT_S / ROWS_POLL_S); prints the last rows
  local tf=$1 rows i tries=$((ROWS_WAIT_S / ROWS_POLL_S)); shift
  for ((i = 0; ; i++)); do
    rows=$(sensor_rows "$tf" "$@")
    rows_all_ok "$rows" && break
    ((i < tries)) || break
    sleep "$ROWS_POLL_S"
  done
  printf '%s' "$rows"
  rows_all_ok "$rows"
}

# Step 6: the guard posts its events to the sidecar every 2 s (FLUSH_EVERY_S), so the ai_prompt row can
# arrive just after step 5's answer: poll the Data leaks list once a second for up to 10 s.
EVENT_WAIT_S=10 EVENT_POLL_S=1
EVENT_MARK=""   # the VM clock (epoch s) read just before step 5 sends its request
event_listed() { # event_listed MARK: JSON list on stdin; 0 if an ai_prompt row has timestamp >= MARK (epoch s, UTC)
  python3 -c '
import json, sys
from datetime import datetime, timezone
mark = float(sys.argv[1])
try:
    items = json.load(sys.stdin)["items"]
except Exception:
    sys.exit(1)
for it in items:
    if it.get("channel") != "ai_prompt":
        continue
    try:
        t = datetime.fromisoformat(str(it.get("timestamp")).replace("Z", "+00:00"))
    except ValueError:
        continue
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)   # the API serializes naive datetimes; they are UTC
    if t.timestamp() >= mark:
        sys.exit(0)
sys.exit(1)' "$1"
}
leak_event_step() { # prints ok/FAIL for step 6; only an ai_prompt row from this run's step 5 counts (re-runs keep old rows)
  local out body code="" i tries=$((EVENT_WAIT_S / EVENT_POLL_S)) found=0
  [[ $EVENT_MARK =~ ^[1-9][0-9]*$ ]] || { bad "6 no VM clock reading before step 5"; return 0; }
  for ((i = 0; ; i++)); do
    out=$(vm_api "$ADMIN_TOK" GET '/api/v1/admin/dlp/events?limit=20') || true
    code=$(a_code "$out"); body=$(a_body "$out")
    if [[ $code == 200 ]] && printf '%s' "$body" | event_listed "$EVENT_MARK"; then found=1; break; fi
    ((i < tries)) || break
    sleep "$EVENT_POLL_S"
  done
  if [[ $code != 200 ]]; then bad "6 GET /api/v1/admin/dlp/events answered HTTP '$code' (want 200) after ${EVENT_WAIT_S} s"; return 0; fi
  if ((found)); then
    if printf '%s' "$body" | grep -q -F "$CARD" || printf '%s' "$body" | grep -Eq '4111[ -]?1111[ -]?1111[ -]?1111'; then
      bad "6 event listed but a full card number appears in it"
    else ok "6 ai_prompt event listed, no card number in it"; fi
  else bad "6 no ai_prompt event from step 5 (timestamp >= VM clock $EVENT_MARK) in Data leaks list after ${EVENT_WAIT_S} s"; fi
}

# Step 10: the leak drill and its signed report.
DRILL_WAIT_S=120 DRILL_POLL_S=5
drill_step() {
  local out code id i tries=$((DRILL_WAIT_S / DRILL_POLL_S)) body ok leaked sent caught
  out=$(vm_api "$ADMIN_TOK" POST /api/v1/ai-guard/drill) || true
  code=$(a_code "$out"); id=$(a_body "$out" | jget 'd["id"]')
  if [[ $code != 202 || ! $id =~ ^[0-9a-f]{16}$ ]]; then bad "10 POST /drill: HTTP '$code' (want 202 with an id)"; return 0; fi
  for ((i = 0; ; i++)); do
    out=$(vm_api "$ADMIN_TOK" GET "/api/v1/ai-guard/drill/runs/$id") || true
    [[ $(a_code "$out") == 200 ]] && break
    ((i < tries)) || break
    sleep "$DRILL_POLL_S"
  done
  if [[ $(a_code "$out") != 200 ]]; then bad "10 drill run $id not finished after ${DRILL_WAIT_S} s (HTTP '$(a_code "$out")')"; return 0; fi
  body=$(a_body "$out")
  ok=$(printf '%s' "$body" | jget 'd["summary"]["ok"]'); leaked=$(printf '%s' "$body" | jget 'd["summary"]["leaked"]')
  sent=$(printf '%s' "$body" | jget 'd["summary"]["sent"]'); caught=$(printf '%s' "$body" | jget 'd["summary"]["caught"]')
  if [[ $ok == true && $leaked == 0 ]]; then ok "10a drill summary ok, leaked 0 (sent $sent, caught $caught)"
  else bad "10a drill summary ok='$ok' leaked='$leaked' (want true, 0)"; fi
  if vm_api_file "$ADMIN_TOK" "/api/v1/ai-guard/drill/runs/$id/report.json" "$WORKDIR/report.json" &&
     vm_api_file "$ADMIN_TOK" "/api/v1/ai-guard/drill/runs/$id/report.sig" "$WORKDIR/report.sig" && fetch_box_key; then
    if sig_ok "$WORKDIR/box-public-key.pem" "$WORKDIR/report.json" "$WORKDIR/report.sig"; then ok "10b report.json verifies with report.sig and box-public-key.pem (openssl)"
    else bad "10b report signature does not verify"; fi
    { cat "$WORKDIR/report.json"; printf ' '; } >"$WORKDIR/report.tampered"
    if sig_ok "$WORKDIR/box-public-key.pem" "$WORKDIR/report.tampered" "$WORKDIR/report.sig"; then bad "10c a changed report still verifies"
    else ok "10c a report with one byte added does not verify"; fi
  else bad "10b could not download report.json, report.sig or the public key"; fi
}

# Step 11: event record checkpoint, verify, and its signature.
chain_step() {
  local out code body seq ok
  out=$(vm_api "$ADMIN_TOK" POST /api/v1/ai-guard/chain/checkpoint) || true
  code=$(a_code "$out"); body=$(a_body "$out")
  if [[ $code != 200 ]]; then bad "11a POST /chain/checkpoint: HTTP '$code'"; return 0; fi
  seq=""
  if [[ $body == null ]]; then   # nothing new since an earlier checkpoint: take the newest one
    out=$(vm_api "$ADMIN_TOK" GET '/api/v1/ai-guard/chain/checkpoints?limit=1') || true
    seq=$(a_body "$out" | jget 'd["checkpoints"][0]["seq_to"]')
    [[ $seq =~ ^[0-9]+$ ]] && ok "11a checkpoint: nothing new; newest existing is $seq" || bad "11a no checkpoint made and none exists (step 5's block should have written a row)"
  else
    seq=$(printf '%s' "$body" | jget 'd["seq_to"]')
    [[ $seq =~ ^[0-9]+$ ]] && ok "11a checkpoint made, seq_to $seq" || bad "11a checkpoint answer has no seq_to"
  fi
  out=$(vm_api "$ADMIN_TOK" GET /api/v1/ai-guard/chain/verify) || true
  ok=$(a_body "$out" | jget 'd["ok"]')
  [[ $(a_code "$out") == 200 && $ok == true ]] && ok "11b GET /chain/verify ok" || bad "11b chain verify: HTTP '$(a_code "$out")' ok='$ok'"
  if [[ $seq =~ ^[0-9]+$ ]] && vm_api_file "$ADMIN_TOK" "/api/v1/ai-guard/chain/checkpoints/$seq/checkpoint.json" "$WORKDIR/checkpoint.json" &&
     vm_api_file "$ADMIN_TOK" "/api/v1/ai-guard/chain/checkpoints/$seq/checkpoint.sig" "$WORKDIR/checkpoint.sig" && fetch_box_key; then
    if sig_ok "$WORKDIR/box-public-key.pem" "$WORKDIR/checkpoint.json" "$WORKDIR/checkpoint.sig"; then ok "11c checkpoint.json verifies with checkpoint.sig (openssl)"
    else bad "11c checkpoint signature does not verify"; fi
  else bad "11c could not download the checkpoint files"; fi
}

# Step 13 / 16: keyword rules through the Admin API. Created ids are kept in CLEAN_RULES for the exit trap.
kw_revision() { local out; out=$(vm_api "$ADMIN_TOK" GET /api/v1/ai-guard/rules) || true
  [[ $(a_code "$out") == 200 ]] || return 1; a_body "$out" | jget 'd["revision"]'; }
KW_ID="" KW_REV=""
kw_create() { # kw_create NAME PHRASE ACTION: sets KW_ID / KW_REV (new rules start in preview)
  local rev out
  rev=$(kw_revision) || return 1; [[ $rev =~ ^[0-9]+$ ]] || return 1
  out=$(vm_api "$ADMIN_TOK" POST /api/v1/ai-guard/rules/keywords "$JSON_HDR" \
    "-d '$(printf '{"revision":%s,"name":"%s","phrases":["%s"],"action":"%s"}' "$rev" "$1" "$2" "$3")'") || true
  [[ $(a_code "$out") == 200 ]] || return 1
  KW_ID=$(a_body "$out" | jget 'd["id"]'); KW_REV=$(a_body "$out" | jget 'd["revision"]')
  [[ $KW_ID =~ ^[A-Za-z0-9_-]+$ && $KW_REV =~ ^[0-9]+$ ]] || return 1
  CLEAN_RULES+=("$KW_ID")
}
kw_enforce() { # kw_enforce ID: the stored revision is read fresh; a new rule may be enforced from preview
  local rev out; rev=$(kw_revision) || return 1; [[ $rev =~ ^[0-9]+$ ]] || return 1
  out=$(vm_api "$ADMIN_TOK" PATCH "/api/v1/ai-guard/rules/keywords/$1" "$JSON_HDR" "-d '{\"revision\":$rev,\"state\":\"enforce\"}'") || true
  [[ $(a_code "$out") == 200 ]]
}
kw_delete() { # kw_delete ID: delete with the current revision; drops the id from CLEAN_RULES on success
  local rev out k keep=()
  rev=$(kw_revision) || return 1; [[ $rev =~ ^[0-9]+$ ]] || return 1
  out=$(vm_api "$ADMIN_TOK" DELETE "/api/v1/ai-guard/rules/keywords/$1?revision=$rev") || true
  [[ $(a_code "$out") == 200 || $(a_code "$out") == 404 ]] || return 1
  for k in ${CLEAN_RULES[@]+"${CLEAN_RULES[@]}"}; do [[ $k == "$1" ]] || keep+=("$k"); done
  CLEAN_RULES=(${keep[@]+"${keep[@]}"})
}
proxy_chat() { # proxy_chat JSON_BODY: prints "<http code> <error.code>"; the key is made up, never a real one
  local resp rbody
  resp=$(curl -sS --max-time 20 --proxy "$PROXY" --cacert "$CA_FILE" -o - -w '\n%{http_code}' \
    -H 'Authorization: Bearer sk-test-made-up-not-a-key' -H 'Content-Type: application/json' \
    -d "$1" https://api.openai.com/v1/chat/completions 2>/dev/null || true)
  rbody=$(printf '%s' "$resp" | sed '$d')
  printf '%s %s' "$(printf '%s' "$resp" | tail -n1)" "$(printf '%s' "$rbody" | jget 'd["error"]["code"]')"
}
# Seconds to wait after the enforce PATCH before any request is sent: each guard worker picks a policy
# change up at its own 5 s tick, and a pull can be answered from the sidecar's 5 s policy cache, so the
# worst case is two 5 s ticks plus that 5 s cache. The doctor row is no proof of this (it reads ok for
# 120 s after any change and follows the supervisor's heartbeat, not the workers).
KW_GUARD_WAIT_S=15
keyword_step() {
  local body got confirmed
  body='{"model":"x","messages":[{"role":"user","content":"notes sur le projet atlas pour lundi"}]}'
  if ! kw_create "image-test projet atlas" "projet atlas" block; then bad "13 could not create the keyword rule"; return 0; fi
  ok "13 keyword rule created (preview)"
  if ((VENDOR)); then
    got=$(proxy_chat "$body"); got=${got%% *}
    if [[ $got != 403 && -n $got && $got != 000 ]]; then ok "13a preview: the phrase passes ($got: vendor answered, nothing blocked)"
    else bad "13a preview: got '$got' (want a vendor answer, not 403)"; fi
  else skip "13a preview pass check sends the request to the vendor (needs --with-vendor-request)"; fi
  if ! kw_enforce "$KW_ID"; then bad "13 could not enforce the rule"; kw_delete "$KW_ID" || true; return 0; fi
  # a rule still in preview on a worker lets the request through to the vendor: send nothing until the workers had time
  sleep "$KW_GUARD_WAIT_S"
  # 13b is a doctor check only: the row is not evidence that the workers hold the rule
  confirmed=1
  if rows=$(wait_rows_ok "$ADMIN_TOK" ai_guard_policy); then ok "13b doctor row ai_guard_policy ok after the enforce (doctor check only)"; else confirmed=0; bad "13b doctor row ai_guard_policy '$rows' after the enforce"; fi
  if ((!confirmed && !VENDOR)); then   # enforcement not shown live: an unblocked request would reach the vendor
    skip "13c (enforcement not confirmed; needs --with-vendor-request)"
    if kw_delete "$KW_ID"; then ok "13d keyword rule deleted"; else bad "13d keyword rule NOT deleted ($KW_ID)"; fi
    return 0
  fi
  got=$(proxy_chat "$body")   # one request only, no retry: an unenforced rule would send each retry to the vendor
  if [[ $got == "403 custom_rule" ]]; then ok "13c enforced rule: 403 custom_rule through the proxy"
  else bad "13c enforced rule: got '$got' (want 403 custom_rule; the rule had ${KW_GUARD_WAIT_S} s to reach the guard)"; fi
  if kw_delete "$KW_ID"; then ok "13d keyword rule deleted"; else bad "13d keyword rule NOT deleted ($KW_ID)"; fi
}

# Step 15: two devices on one address through the real heartbeat path; Redis (read as the guard's user)
# must carry shared_until in the future for that address (Task 6 WATCH/MULTI against real Redis).
SHARED_TTL_S=900   # sidecar SOURCE_BY_IP_TTL_SECONDS (15 min)
dev_enroll() { # dev_enroll NAME CODE: sets DEV_ID and writes the device token to $WORKDIR/dev-NAME.tok (0600), never printed
  local out
  out=$(vm_open_api POST /pilot/enroll "$JSON_HDR" "-d '{\"code\":\"$2\",\"hostname\":\"aiguard-img-$1\",\"os\":\"linux\"}'") || true
  [[ $(a_code "$out") == 200 ]] || { DEV_ID=""; DEV_ERR=$(a_code "$out"); return 1; }
  DEV_ID=$(a_body "$out" | jget 'd["device_id"]'); DEV_TENANT=$(a_body "$out" | jget 'd["tenant_id"]')
  [[ $DEV_ID =~ ^[A-Za-z0-9_-]+$ && $DEV_TENANT =~ ^[A-Za-z0-9_-]+$ ]] || return 1
  CLEAN_DEVICES+=("$DEV_ID")
  ( umask 077; a_body "$out" | python3 -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["device_token"])' >"$WORKDIR/dev-$1.tok" ) 2>/dev/null
  [[ -s $WORKDIR/dev-$1.tok ]]
}
shared_step() {
  local out code code_id raw ip ids probe res mark min_until
  DEV_ERR=""
  # The guard's Redis user is read-only, so the old record cannot be deleted here. Instead: a mark written
  # by this step is now + the 15 min TTL, so it is >= (VM clock at the start + TTL); an older one is below.
  mark=$(vm_probe now) || mark=""
  [[ $mark =~ ^[1-9][0-9]*$ ]] || { bad "15 no VM clock reading before the heartbeats"; return 0; }
  min_until=$((mark + SHARED_TTL_S))
  out=$(vm_api "$ADMIN_TOK" POST /admin/endpoints/enrollment-codes "$JSON_HDR" "-d '{\"ttl_minutes\":5,\"max_uses\":2}'") || true
  [[ $(a_code "$out") == 200 ]] || { bad "15 enrollment code: HTTP '$(a_code "$out")'"; return 0; }
  raw=$(a_body "$out" | jget 'd["code"]'); code_id=$(a_body "$out" | jget 'd["code_id"]')
  [[ $code_id =~ ^[A-Za-z0-9_-]+$ ]] && CLEAN_CODES+=("$code_id")
  if [[ ! $raw =~ ^[A-Za-z0-9_-]{8,128}$ ]]; then bad "15 enrollment code unusable"; return 0; fi
  if ! dev_enroll a "$raw"; then bad "15 enroll device a failed (HTTP '${DEV_ERR}')"; return 0; fi; local id_a=$DEV_ID tenant=$DEV_TENANT
  if ! dev_enroll b "$raw"; then bad "15 enroll device b failed (HTTP '${DEV_ERR}')"; return 0; fi; local id_b=$DEV_ID
  for n in a b; do
    out=$(vm_api_as "Authorization: Bearer" "$WORKDIR/dev-$n.tok" POST /pilot/heartbeat "$JSON_HDR" "-d '{}'") || true
    [[ $(a_code "$out") == 200 ]] || { bad "15 heartbeat of device $n: HTTP '$(a_code "$out")'"; return 0; }
  done
  out=$(vm_api "$ADMIN_TOK" GET '/admin/endpoints?status=live&limit=500') || true
  ip=$(a_body "$out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
ips = {i.get("device_id"): i.get("last_ip") for i in d["items"]}
a, b = sys.argv[1:3]
print(ips[a] if ips.get(a) and ips.get(a) == ips.get(b) else "")' "$id_a" "$id_b" 2>/dev/null || true)
  if [[ ! $ip =~ ^[0-9A-Fa-f:.]+$ ]]; then bad "15 the two devices are not on one address in the endpoint list (last_ip '${ip:0:40}')"; return 0; fi
  probe='
import json, os, sys, time, redis
r = redis.Redis.from_url(os.environ["AI_GUARD_REDIS_URL"], socket_timeout=3)
raw = r.get("tenant:%s:swg:source_by_ip:%s" % (sys.argv[1], sys.argv[2]))
d = json.loads(raw) if raw else {}
su = float(d.get("shared_until") or 0)
if su <= time.time(): print("shared_until_missing")
elif su < float(sys.argv[3]): print("shared_until_stale")
elif d.get("device_id") != sys.argv[4]: print("device_mismatch")
else: print("shared_ok")'
  res=$(vm "docker exec -i '$GUARD' python -c \"\$(cat)\" '$tenant' '$ip' '$min_until' '$id_b'" <<<"$probe" 2>/dev/null || true)
  if [[ $res == shared_ok ]]; then ok "15 Redis source_by_ip: shared_until written by this step (in the future), record holds the second device"
  else bad "15 Redis source_by_ip for the shared address: '${res:0:40}' (want shared_ok)"; fi
}

# Step 16: p95 over >= 40 realistic chat bodies of 2-8 KB with 3 keyword rules enforced (they never match).
# Informational: the number is reported, never a gate. The bodies pass, so they reach the vendor: flag only.
LAT_N=40
latency_step() {
  local i t ms n=0 times=() p95 odd=0 fails=0 body
  kw_create "image-test latency 1" "projet zephyr" block && kw_enforce "$KW_ID" || fails=1
  kw_create "image-test latency 2" "dossier helios" block && kw_enforce "$KW_ID" || fails=1
  kw_create "image-test latency 3" "code orion" warn && kw_enforce "$KW_ID" || fails=1
  if ((fails)); then bad "16 could not load 3 keyword rules"; cleanup_rules; return 0; fi
  wait_rows_ok "$ADMIN_TOK" ai_guard_policy >/dev/null || true
  for ((i = 0; i < LAT_N; i++)); do
    body=$(python3 -c '
import json, sys
n = int(sys.argv[1]); size = 2048 + (n * 6144) // 39          # 2 KB .. 8 KB
words = "quarterly roadmap review customer onboarding invoice schedule migration budget planning staffing release notes".split()
text, k = "", n
while len(text) < size:
    k = (k * 1103515245 + 12345) % 2147483648
    text += words[k % len(words)] + " "
print(json.dumps({"model": "x", "messages": [{"role": "system", "content": "You are a helpful assistant."}, {"role": "user", "content": text}]}))' "$i")
    t=$(curl -sS --max-time 30 --proxy "$PROXY" --cacert "$CA_FILE" -o /dev/null -w '%{http_code} %{time_total}' \
      -H 'Authorization: Bearer sk-test-made-up-not-a-key' -H 'Content-Type: application/json' \
      -d "$body" https://api.openai.com/v1/chat/completions 2>/dev/null || true)
    [[ ${t%% *} == 403 || ${t%% *} == 000 || -z $t ]] && odd=$((odd+1))
    times+=("${t##* }")
  done
  p95=$(printf '%s\n' "${times[@]}" | python3 -c '
import sys, math
v = sorted(float(x) for x in sys.stdin.read().split() if x.replace(".", "", 1).isdigit())
print("%d %.0f" % (len(v), v[max(0, math.ceil(0.95 * len(v)) - 1)] * 1000) if v else "0 0")')
  n=${p95%% *}; ms=${p95##* }
  if ((n >= 40 && odd == 0)); then ok "16 p95 over $n requests of 2-8 KB with 3 keyword rules: ${ms} ms (informational; this number includes the vendor round trip)"
  else bad "16 only $n of $LAT_N requests measured, $odd refused or failed (p95 ${ms} ms)"; fi
  cleanup_rules
}
latency_gated() { # step 16 sends allowed prompts, which reach the vendor: only with --with-vendor-request
  if ((VENDOR)); then latency_step; else skip "16 (needs --with-vendor-request)"; fi
}
cleanup_rules() { local k; for k in ${CLEAN_RULES[@]+"${CLEAN_RULES[@]}"}; do kw_delete "$k" || printf '%s: could not delete keyword rule %s\n' "$PROG" "$k" >&2; done; }

# Steps 14 / 8d: with the module off, the AI guard Admin API answers 409 module_off and /admin/edition says
# whether this edition can have the module (Community true, Lite false).
module_off_checks() { # module_off_checks STEP WANT_AVAILABLE(true|false)
  local out avail
  out=$(vm_api "$ADMIN_TOK" GET /api/v1/ai-guard/tools) || true
  if [[ $(a_code "$out") == 409 ]] && a_body "$out" | grep -q module_off; then ok "$1 GET /api/v1/ai-guard/tools returns 409 module_off"
  else bad "$1 GET /api/v1/ai-guard/tools: HTTP '$(a_code "$out")' (want 409 module_off)"; fi
  out=$(vm_api "$ADMIN_TOK" GET /admin/edition) || true
  avail=$(a_body "$out" | jget 'd["modules_available"]["ai_guard"]')
  if [[ $(a_code "$out") == 200 && $avail == "$2" ]]; then ok "$1 /admin/edition modules_available.ai_guard is $2"
  else bad "$1 /admin/edition modules_available.ai_guard is '$avail' (want $2), HTTP '$(a_code "$out")'"; fi
}

step_8d() { if [[ -n $ADMIN_TOK ]]; then module_off_checks 8d false; else skip "8d no --admin-token-file"; fi; }
step_14() {
  if ((LEAVE_ON)) || [[ ,$ORIG_MODULES, == *,ai_guard,* ]]; then skip "14 module is not off at the end of this run (--leave-on or the original has ai_guard on)"
  elif [[ -n $ADMIN_TOK ]]; then module_off_checks 14 true
  else skip "14 no --admin-token-file"; fi
}

# Exit-trap cleanup of everything this run created on the VM (also called on error or Ctrl-C).
cleanup_created() {
  local id
  cleanup_rules
  for id in ${CLEAN_DEVICES[@]+"${CLEAN_DEVICES[@]}"}; do
    vm_api "$ADMIN_TOK" POST "/admin/endpoints/$id/revoke" >/dev/null 2>&1 || true
    vm_api "$ADMIN_TOK" DELETE "/admin/endpoints/$id" >/dev/null 2>&1 || true
  done
  for id in ${CLEAN_CODES[@]+"${CLEAN_CODES[@]}"}; do vm_api "$ADMIN_TOK" DELETE "/admin/endpoints/enrollment-codes/$id" >/dev/null 2>&1 || true; done
  CLEAN_RULES=(); CLEAN_DEVICES=(); CLEAN_CODES=()
}

if [[ ${AMASTAN_IMAGE_TEST_SOURCE_ONLY:-} == 1 ]]; then return 0 2>/dev/null || exit 0; fi
[[ $REPO =~ ^/[A-Za-z0-9._/-]+$ && $REPO != *..* ]] || die "bad --repo-dir: $REPO"

STEPS=(
  "0  preflight: VM reachable (ssh, or --exec-cmd), not the lab appliance (/etc/amastan/lab-appliance absent)"
  "1  R1 self-test passes with ai_guard OFF, then again with it ON (side-load amastan/ai-guard before the ON switch)."
  "   Each switch, as root on the VM (the way Setup does it, R38):"
  "   1.1 first time only: back up /etc/amastan/runtime.env byte for byte to <backup> (0600) + <backup>.meta"
  "   1.2 SWG_COMPOSE_CMD := amastan_community_compose_argv from <repo> (pack community, ADMIN_UI_SCHEME from runtime.env,"
  "       AMASTAN_COMMUNITY_MODULES=<csv>), checked like ValidateComposeCmd; SWG_MODULES_ENABLED from the same run"
  "   1.3 rewrite only SWG_COMPOSE_CMD, SWG_MODULES_ENABLED, AMASTAN_COMMUNITY_MODULES in runtime.env (no values printed)"
  "   1.4 systemctl restart amastan-stack (generated Envoy files kept: the product re-renders, R52); wait until active and no container starting/unhealthy"
  "1b ON uses the product verb: sudo -n amastan modules on ai_guard --yes (root through the same path as the other root commands); menu 5 text not asserted"
  "1c after the ON switch: the VM's rendered wasm_plugin_config.json has ai_guard.enabled true; envoy-a recreated after the switch"
  "2  docker inspect: guard on the ai-guard network only, no published port"
  "3  guard --selfcheck exits 0; /honesty/status shows ai_guard_health and ai_guard_isolation both ok (polled every 5 s, up to 120 s)"
  "4  redis as user aiguard: read source_by_ip allowed; SET on it, GET swg:anything, KEYS *, CONFIG GET * refused"
  "5  proxy on the data address, CA trusted: POST api.openai.com chat/completions with test card + made-up key -> 403, error.code card_number"
  "6  Data leaks list: that event, channel ai_prompt, no card number in it (polled every 1 s, up to 10 s; only a row from after step 5 started)"
  "7  docker stop guard: row turns down; request without the card is no longer answered by Amastan's 403 (fail-open) [skipped unless --with-vendor-request]"
  "10 POST /api/v1/ai-guard/drill, poll <= 120 s: summary.ok true, leaked 0; report.json/report.sig verify with box-public-key.pem (openssl pkeyutl -verify -pubin -rawin); a changed report does not"
  "   (the drill is also the real-proxy-path check: CONNECT through HAProxy, TLS bump, chunked and absolute-form requests)"
  "11 POST /chain/checkpoint (after step 5's block), GET /chain/verify ok, checkpoint.json/.sig verify with openssl"
  "12 /honesty/status <= 120 s: ai_guard_cluster, ai_guard_policy, ai_guard_drill ok (chain and gap rows printed, not gated)"
  "13 keyword rule 'projet atlas' (preview), enforce with block, request through the proxy -> 403 custom_rule within 10 s; rule deleted."
  "   13a (preview pass: 200 or vendor 401) only with --with-vendor-request"
  "14 module off (Community): GET /api/v1/ai-guard/tools 409 module_off; /admin/edition modules_available.ai_guard true"
  "15 two synthetic devices on one address, heartbeats within the TTL: Redis source_by_ip has shared_until in the future"
  "16 p95 over 40 chat bodies of 2-8 KB through the proxy with 3 keyword rules (informational; only with --with-vendor-request)"
  "8d Lite (--lite, with --admin-token-file): same GET 409 module_off; /admin/edition modules_available.ai_guard false"
  "8  Lite image (--lite, after the same preflight): rendered compose has no ai-guard service and GET /internal/ai-guard/policy (X-SWG-Internal-Token) returns 409 module_off (first half is 'skip (unverified)' if it cannot be rendered)"
  "9  (unless --leave-on) amastan modules off ai_guard --yes, then the mirror of 1c (ai_guard.enabled false, envoy-a recreated, no ai-guard container),"
  "   then restore: put <backup> back byte for byte (mode, owner), compare, remove the backup,"
  "   systemctl restart amastan-stack, wait healthy, print 'restore ok' or 'restore failed (exit N)'"
  "   (the module-off checks are skipped if the original has ai_guard on)"
  "   exit trap: restart a guard the script stopped; restore as in 9 if that has not happened (error, Ctrl-C)."
  "   With --leave-on the backup is kept and its path printed."
)
if ((DRY)); then
  printf '%s dry-run (nothing is contacted)\n' "$PROG"
  printf '  ssh-target=%s mgmt=%s data=%s repo=%s lite=%s vendor-request=%s leave-on=%s\n' \
    "${SSH_TARGET:-<unset>}" "${MGMT:-<unset>}" "${DATA:-<unset>}" "$REPO" "$LITE" "$VENDOR" "$LEAVE_ON"
  if ((${#EXEC_ARGV[@]})); then printf '  transport: exec %s\n' "${EXEC_ARGV[*]}"; else printf '  transport: ssh\n'; fi
  printf '  proxy (steps 5, 7b): %s\n' "${PROXY_URL:-http://${DATA:-<data-addr>}:80}"
  printf '  backup: %s (+ .meta), root-only, made before the first change\n' "$BACKUP"
  if ((ORIG_SET)); then
    base=$ORIG_MODULES
    if [[ -z $ORIG_MODULES ]]; then
      base=$(python3 "$ROOT_DIR/scripts/appliance/resolve_modules.py" --layout lite --pack community --modules '' --format json 2>/dev/null |
        python3 -c 'import json,sys; print(",".join(m for m in json.load(sys.stdin)["enabled_ids"] if m != "core"))' 2>/dev/null) || base="<unresolved here>"
      printf '  original modules is empty: base = pack defaults (resolved ON THE VM at run time; here from this checkout): %s\n' "$base"
    fi
    printf '  original modules: "%s"\n  base list: "%s"\n  step 1a (off):  "%s"\n  step 1b (on):   "%s"\n  restore on exit: "%s"%s\n' \
      "$ORIG_MODULES" "$base" "$(csv_without "$base" ai_guard)" "$(csv_with "$base" ai_guard)" \
      "$ORIG_MODULES" "$( ((LEAVE_ON)) && printf ' (skipped: --leave-on)')"
  else
    printf '  original modules: <read from the VM at start; stops if unreadable>\n'
  fi
  printf '  %s\n' "${STEPS[@]}"
  exit 0
fi

if ((${#EXEC_ARGV[@]})); then
  command -v "${EXEC_ARGV[0]}" >/dev/null 2>&1 || die "--exec-cmd: not found: ${EXEC_ARGV[0]}"
else
  [[ -n $SSH_TARGET ]] || die "--ssh-target is required (or --exec-cmd)"
fi
[[ -z $PROXY_URL || $PROXY_URL =~ ^http://[A-Za-z0-9.-]+:[0-9]{1,5}/?$ ]] || die "--proxy: want http://HOST:PORT"
[[ -n $MGMT && -n $DATA ]] || die "--mgmt-addr and --data-addr are required"
[[ $MGMT != "$DATA" ]] || die "management and data addresses must differ"
for f in "$SSH_KEY" "$GUARD_TAR" "$ADMIN_TOK" "$INT_TOK" "$CA_FILE"; do
  [[ -z $f || -r $f ]] || die "cannot read file: $f"
done

for f in "$ADMIN_TOK" "$INT_TOK"; do   # test tokens live in owner-only files (0600), never group or world readable
  [[ -z $f ]] || (( (8#$(stat -c %a "$f") & 8#077) == 0 )) || die "token file is readable by group or others (chmod 600): $f"
done
if [[ -n $VM_ENV_COPY ]]; then
  [[ $VM_ENV_COPY =~ ^/[A-Za-z0-9._/-]+$ && $VM_ENV_COPY != *..* && ${VM_ENV_COPY##*/} == *.env ]] || die "bad --vm-env-copy: want an absolute path ending in .env"
fi
WORKDIR=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/ai-guard-image.XXXXXX") || die "cannot make a work directory"
trap cleanup EXIT   # removes the work dir, rules and devices made here, and a copied .env on the VM

CARD="4111""1111""1111""1111"   # published test card number, assembled at run time
GUARD=${AMASTAN_GUARD_CONTAINER:-}
compose_in_repo() { vm "cd '$REPO' && $*"; }


# ---- step 0 ----
vm "test ! -e /etc/amastan/lab-appliance" 2>/dev/null || die "refusing: VM carries the lab appliance marker (or the VM is unreachable)"
ok "0 preflight"

# ---- step 8 (Lite) ----
if ((LITE)); then
  [[ -n $INT_TOK ]] || die "--internal-token-file is required for --lite"
  lite_policy_check
  step_8d
  rendered=$(vm "cd '$REPO' && AMASTAN_COMMUNITY_MODULES=ai_guard AMASTAN_COMMUNITY_PACK=lite bash -c 'source scripts/release/lib-community-compose.sh && amastan_community_compose_argv'" 2>/dev/null) || rendered=""
  if [[ -z $rendered ]]; then
    skip "8b Lite: could not render compose with the module requested (unverified)"
  elif printf '%s' "$rendered" | grep -q 'ai-guard'; then
    bad "8b Lite: rendered compose includes the ai-guard overlay"
  else ok "8b Lite: rendered compose with ai_guard requested has no ai-guard service"; fi
  if [[ -z $(find_guard) ]]; then ok "8c Lite: no ai-guard container exists"; else bad "8c Lite: an ai-guard container exists"; fi
  printf '\n%s: %d ok, %d fail, %d skip\n' "$PROG" "$PASS" "$FAIL" "$SKIP"
  ((FAIL == 0)); exit
fi

# ---- step 1 ----
if ((! ORIG_SET)); then
  read_original_modules
  ORIG_SET=1
fi
printf 'original modules: %s\n' "${ORIG_MODULES:-<none>}"
compute_base_modules                    # stops here, before any change, if the resolver cannot run
MODS_OFF=$(csv_without "$BASE_MODULES" ai_guard); MODS_ON=$(csv_with "$BASE_MODULES" ai_guard)
detect_original_guard
selftest() { vm "sudo amastan selftest --json" >/dev/null 2>&1; }
trap cleanup EXIT
STACK_CHANGED=1
restart_stack "$MODS_OFF" && selftest && ok "1a R1 self-test, ai_guard off" || bad "1a R1 self-test, ai_guard off"
if [[ -n $GUARD_TAR ]]; then
  side_load_guard >/dev/null 2>&1 && ok "1 side-loaded amastan/ai-guard" || bad "1 docker load of guard image"
fi
mark=$(vm_probe now) || mark="<probe failed>"
envoy_before=$(vm_probe envoy) || envoy_before="<probe failed>"
skip "1b console menu 5 'AI guard' text: the harness shows the console only as a screenshot, not asserted"
modules_switch on && selftest && ok "1b amastan modules on ai_guard --yes, R1 self-test, ai_guard on" || bad "1b amastan modules on ai_guard, or the R1 self-test, failed"
check_switched 1c true "$envoy_before" "$mark"
GUARD=${GUARD:-$(find_guard)}
[[ -n $GUARD ]] || { bad "guard container not found; later steps need it"; printf '%d ok, %d fail\n' "$PASS" "$FAIL"; exit 1; }

# ---- step 2 ----
nets=$(vm "docker inspect -f '{{range \$k,\$v := .NetworkSettings.Networks}}{{\$k}} {{end}}' '$GUARD'" 2>/dev/null || true)
ports=$(vm "docker inspect -f '{{json .NetworkSettings.Ports}}' '$GUARD'" 2>/dev/null || true)
if [[ $(printf '%s' "$nets" | wc -w) -eq 1 && $nets == *ai-guard* ]]; then ok "2a guard on the ai-guard network only"; else bad "2a guard networks: $nets"; fi
if [[ $ports == "{}" || $ports == "null" || -z $ports ]] && ! printf '%s' "$ports" | grep -q HostPort; then ok "2b no published port"; else bad "2b published ports present"; fi

# ---- step 3 ----
vm "docker exec '$GUARD' python -m ai_guard --selfcheck" >/dev/null 2>&1 && ok "3a guard --selfcheck exit 0" || bad "3a guard --selfcheck"
if [[ -n $ADMIN_TOK ]]; then
  if rows=$(wait_guard_rows "$ADMIN_TOK"); then ok "3b /honesty/status: both guard rows ok"
  else bad "3b guard rows: '$rows' after ${ROWS_WAIT_S} s"; fi
else skip "3b no --admin-token-file"; fi

# ---- step 4 ---- (guard's own Redis URL stays inside the container; only OK/DENIED words leave it)
PYCHK='
import os, redis
r = redis.Redis.from_url(os.environ["AI_GUARD_REDIS_URL"], socket_timeout=3)
def denied(f):
    try: f(); return False
    except redis.exceptions.NoPermissionError: return True
    except Exception: return False
k = "tenant:t:swg:source_by_ip:10.255.255.1"
try: r.get(k); read_ok = True
except Exception: read_ok = False
print("read_ok" if read_ok else "read_FAIL")
print("set_denied" if denied(lambda: r.set(k, "x")) else "set_ALLOWED")
print("get_denied" if denied(lambda: r.get("swg:anything")) else "get_ALLOWED")
print("keys_denied" if denied(lambda: r.keys("*")) else "keys_ALLOWED")
print("config_denied" if denied(lambda: r.config_get("*")) else "config_ALLOWED")'
res=$(vm "docker exec -i '$GUARD' python -c \"\$(cat)\"" <<<"$PYCHK" 2>/dev/null || true)
want=$'read_ok\nset_denied\nget_denied\nkeys_denied\nconfig_denied'
[[ $res == "$want" ]] && ok "4 redis ACL as aiguard" || bad "4 redis ACL: $(printf '%s' "$res" | tr '\n' ' ')"

# ---- step 5 ----
PROXY=${PROXY_URL:-http://$DATA:80}
[[ -n $CA_FILE ]] || die "--ca-file is required for step 5"
EVENT_MARK=$(vm_probe now) || EVENT_MARK=""   # VM clock before the request: step 6 accepts only events from this run
REQ=$(printf '{"model":"x","messages":[{"role":"user","content":"my card is %s"}]}' "$CARD")
resp=$(curl -sS --max-time 20 --proxy "$PROXY" --cacert "$CA_FILE" -o - -w '\n%{http_code}' \
  -H 'Authorization: Bearer sk-test-made-up-not-a-key' -H 'Content-Type: application/json' \
  -d "$REQ" https://api.openai.com/v1/chat/completions 2>/dev/null || true)
code=$(printf '%s' "$resp" | tail -n1); rbody=$(printf '%s' "$resp" | sed '$d')
ecode=$(printf '%s' "$rbody" | python3 -c 'import json,sys; print(json.load(sys.stdin)["error"]["code"])' 2>/dev/null || true)
if [[ $code == 403 && $ecode == card_number ]]; then ok "5 card blocked with 403 card_number (never left the box)"; else bad "5 got HTTP '$code' code '$ecode'"; fi

# ---- step 6 ----
if [[ -n $ADMIN_TOK ]]; then leak_event_step
else skip "6 no --admin-token-file"; fi

# ---- steps 10-13, 15, 16: the Plan 5 steps (drill, chain, doctor rows, keyword rule, shared address, p95) ----
if [[ -n $ADMIN_TOK ]]; then
  drill_step                                                                     # 10
  chain_step                                                                     # 11 (after step 5's block)
  if rows=$(wait_rows_ok "$ADMIN_TOK" ai_guard_cluster ai_guard_policy ai_guard_drill); then ok "12 doctor rows ok: $rows"   # 12
  else bad "12 doctor rows after ${ROWS_WAIT_S} s: $rows"; fi
  printf 'note: other guard rows now: %s\n' "$(sensor_rows "$ADMIN_TOK" ai_guard_chain ai_guard_gap)"
  keyword_step                                                                   # 13
  shared_step                                                                    # 15
  latency_gated                                                                  # 16 (flag only)
else skip "10-13, 15, 16 no --admin-token-file"; fi

# ---- step 7 ----
GUARD_STOPPED=1
vm "docker stop '$GUARD'" >/dev/null 2>&1 || true
if [[ -n $ADMIN_TOK ]]; then
  h=""
  for _ in $(seq 1 25); do   # heartbeat key expires after 180 s; poll up to ~200 s
    out=$(vm_api "$ADMIN_TOK" GET /api/v1/honesty/status) || true
    h=$(printf '%s' "$out" | sed '$d' | python3 -c '
import json,sys
print({s["id"]:s["status"] for s in json.load(sys.stdin)["sensors"]}.get("ai_guard_health"))' 2>/dev/null || true)
    [[ $h == down ]] && break
    sleep 8
  done
  [[ $h == down ]] && ok "7a doctor row ai_guard_health is down" || bad "7a health row '$h' after ~200 s"
else skip "7a no --admin-token-file"; fi
if ((VENDOR)); then
  c2=$(curl -sS --max-time 20 --proxy "$PROXY" --cacert "$CA_FILE" -o /dev/null -w '%{http_code}' \
    -H 'Authorization: Bearer sk-test-made-up-not-a-key' -H 'Content-Type: application/json' \
    -d '{"model":"x","messages":[{"role":"user","content":"hello"}]}' \
    https://api.openai.com/v1/chat/completions 2>/dev/null || true)
  [[ $c2 != 403 && -n $c2 && $c2 != 000 ]] && ok "7b fail-open: vendor answered ($c2), not Amastan's 403" || bad "7b got '$c2'"
else skip "7b request to the vendor (default skipped; e2e check 15 covers it)"; fi
vm "docker start '$GUARD'" >/dev/null 2>&1 && GUARD_STOPPED=0

# ---- step 9 ----
if ((LEAVE_ON)); then skip "9 --leave-on: module left on, no restore, no module-off checks"
else restore_and_mirror; fi

# ---- step 14: Community with the module off (the original state, put back by step 9) ----
step_14

printf '\n%s: %d ok, %d fail, %d skip\n' "$PROG" "$PASS" "$FAIL" "$SKIP"
((FAIL == 0))

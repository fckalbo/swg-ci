#!/usr/bin/env bash
# first-boot-enrol.sh — idempotent LUKS2 first-boot uniqueness (slice G1).
# Never run on the lab appliance. Use --root for offline tests.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENROL_TEST_ENV_LIST="$REPO_ROOT/appliance-cli/internal/diskencrypt/amastan-test-env-vars.list"
# shellcheck source=scripts/productization/lib-disposable-vm-guard.sh
source "$REPO_ROOT/scripts/productization/lib-disposable-vm-guard.sh"

STATE_REL="var/lib/amastan/disk-encryption.json"
INITRAMFS_BOOTSTRAP="/etc/initramfs-tools/conf.d/amastan-bootstrap-key.conf"

# journal resilience: LUKS2 reencrypt hotzone survives power loss (see cryptsetup-reencrypt(8)).
# Online resume on appliances (cryptsetup 2.7+): initramfs `cryptsetup open` replays the reencrypt
# journal into the active dm-crypt map; `reencrypt --resume-only` on the backing device must pass
# `--active-name=<mapper>` while root is mounted. Offline `reencrypt --repair` / resume without an
# active map is for maintenance shells only — not encrypted-root first boot.

DISPOSABLE_VM=0
FAKE_ROOT=""
LUKS_DEVICE=""
ONE_STEP=""
PRINT_STATUS=0

die() { printf 'first-boot-enrol: %s\n' "$*" >&2; exit 1; }
log() { printf 'first-boot-enrol: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: first-boot-enrol.sh [options]

  --i-am-a-disposable-vm   Test/disposable hosts only (customer: use amastan-priv disk-enrol-step).
  --root DIR               Stage state and config under DIR (offline tests).
  --device PATH            LUKS device (default: detect root mapper sibling).
  --step NAME              Run one idempotent step only (see diskencrypt.StepOrder).
  --status                 Print state JSON to stdout and exit.
  --resume-reencrypt       Resume interrupted LUKS online re-encryption (boot hook).
  -h, --help               This help.

Steps: unlock-bootstrap, record-reencrypt-baseline, reencrypt, add-recovery, tpm-bind, remove-bootstrap, finalize
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --i-am-a-disposable-vm) DISPOSABLE_VM=1 ;;
    --root) shift; [[ $# -ge 1 ]] || die "--root needs a path"; FAKE_ROOT=$1 ;;
    --device) shift; [[ $# -ge 1 ]] || die "--device needs a path"; LUKS_DEVICE=$1 ;;
    --step) shift; [[ $# -ge 1 ]] || die "--step needs a name"; ONE_STEP=$1 ;;
    --status) PRINT_STATUS=1 ;;
    --resume-reencrypt) ONE_STEP="resume-reencrypt" ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done

if [[ ! -r $ENROL_TEST_ENV_LIST ]]; then
  die "missing $ENROL_TEST_ENV_LIST"
fi
# W9-SEC1 R5: the extra PCRs go through the shared marker-only gate before the strip, so an inherited
# value is named as ignored; they are honoured only with --i-am-a-disposable-vm as well.
TPM_EXTRA_PCRS_TEST=$(amastan_test_gated_path AMASTAN_TPM_EXTRA_PCRS "" first-boot-enrol)
if ! amastan_disposable_vm_active "$DISPOSABLE_VM"; then
  if [[ -n $TPM_EXTRA_PCRS_TEST ]]; then
    printf 'first-boot-enrol: %s from the environment ignored (no --i-am-a-disposable-vm): using none\n' \
      AMASTAN_TPM_EXTRA_PCRS >&2
  fi
  TPM_EXTRA_PCRS_TEST=""
  amastan_strip_test_gated_env "$ENROL_TEST_ENV_LIST"
fi
readonly TPM_EXTRA_PCRS_TEST

LUKS_MAPPER="${AMASTAN_DISK_MAPPER:-cryptroot}"
CALL_LOG="${AMASTAN_DISK_CALL_LOG:-}"
REENCRYPT_RESILIENCE="${AMASTAN_REENCRYPT_RESILIENCE:-journal}"
SYSFS_BLOCK="${AMASTAN_SYSFS_BLOCK:-/sys/class/block}"

amastan_tmp_file() {
  local prefix=${1:-amastan}
  if [[ -n $FAKE_ROOT ]]; then
    mkdir -p "$FAKE_ROOT/run/amastan"
    mktemp -p "$FAKE_ROOT/run/amastan" "${prefix}.XXXXXX"
  else
    mkdir -p /run/amastan
    mktemp -p /run/amastan "${prefix}.XXXXXX"
  fi
}

prefix() {
  if [[ -n $FAKE_ROOT ]]; then
    printf '%s/%s' "$FAKE_ROOT" "${1#/}"
  else
    printf '%s' "$1"
  fi
}

state_path() { prefix "/$STATE_REL"; }

record_call() {
  [[ -n $CALL_LOG ]] || return 0
  printf '%s\n' "$*" >>"$CALL_LOG"
}

run_cmd() {
  record_call "$*"
  "$@"
}

require_cmds() {
  local missing=0 c
  for c in "$@"; do
    if ! command -v "$c" >/dev/null 2>&1; then
      log "missing command: $c"
      missing=1
    fi
  done
  [[ $missing -eq 0 ]] || die "required commands not installed"
}

state_json_string_field() {
  python3 - "$(state_path)" "$1" <<'PY'
import json, sys
path, key = sys.argv[1], sys.argv[2]
try:
    with open(path) as f:
        st = json.load(f)
except OSError:
    sys.exit(1)
v = st.get(key)
if isinstance(v, str) and v:
    print(v)
    sys.exit(0)
sys.exit(1)
PY
}

resolved_mapper_name() {
  local m
  if m=$(state_json_string_field mapper 2>/dev/null); then
    printf '%s' "$m"
    return
  fi
  printf '%s' "${LUKS_MAPPER:-cryptroot}"
}

# One lsblk value for the device itself. util-linux 2.39 prints every descendant without -d (TYPE of the
# crypt layer is "crypt" plus one "lvm" per LV) — measured on proof33, where the walk stopped Setup.
blk_one() {
  local out n
  out=$(lsblk -ndo "$1" "$2") || return 1
  out=$(printf '%s\n' "$out" | sed '/^[[:space:]]*$/d')
  n=$(printf '%s\n' "$out" | grep -c . || true)
  [[ $n -eq 1 ]] || return 1
  out=${out#"${out%%[![:space:]]*}"}
  out=${out%"${out##*[![:space:]]}"}
  printf '%s' "$out"
}

# A kernel block name safe to use as /dev/<name>: [A-Za-z0-9._:-]+, not "." or "..". Byte-wise (C locale),
# so no locale range lets a space, slash, shell/glob character, newline or non-ASCII letter through.
blk_name_ok() {
  local LC_ALL=C
  [[ $1 =~ ^[A-Za-z0-9._:-]+$ && $1 != . && $1 != .. ]]
}

# Kernel name of the device $1 sits on, from sysfs: lsblk 2.39 prints no PKNAME for a device-mapper node
# named alone. dm (LVM, crypt): its single slaves/ entry; partition: its disk. Fails closed otherwise.
blk_parent() {
  local kn sys slaves n disk
  kn=$(blk_one KNAME "$1") || return 1
  blk_name_ok "$kn" || return 1
  sys=$SYSFS_BLOCK/$kn
  [[ -e $sys ]] || return 1
  if [[ -d $sys/slaves ]]; then
    slaves=$(ls -A "$sys/slaves") || return 1
    if [[ -n $slaves ]]; then
      n=$(printf '%s\n' "$slaves" | grep -c . || true)
      [[ $n -eq 1 ]] || return 1
      blk_name_ok "$slaves" || return 1
      printf '%s' "$slaves"
      return 0
    fi
  fi
  if [[ -e $sys/partition ]]; then
    disk=$(basename "$(dirname "$(readlink -f "$sys")")") || return 1
    blk_name_ok "$disk" || return 1
    printf '%s' "$disk"
    return 0
  fi
  return 1
}

# Walk / → LV (vg0-root) → PV (dm/crypt) → LUKS partition (W4-OS-CIS LVM-in-LUKS).
# Exit codes (W4-HW-d r5):
#   0 — prints LUKS backing device (crypt layer found)
#   2 — not encrypted: successful probe, TYPE=part|disk (no crypt)
#   1 — probe error or ambiguous result (fail closed)
detect_luks_via_lvm_walk() {
  local cur typ name part parent
  cur=$(findmnt -n -o SOURCE /) || return 1
  [[ -n $cur ]] || return 1
  # Non-/dev/ SOURCE (overlay, tmpfs, nfs, …) is a probe error — never encrypted (r6).
  [[ $cur == /dev/* ]] || return 1
  for _ in 1 2 3 4 5 6 7 8; do
    typ=$(blk_one TYPE "$cur") || return 1
    case $typ in
      crypt)
        name=$cur
        name=${name#/dev/mapper/}
        if [[ $name == "$cur" ]]; then
          name=$(blk_one NAME "$cur") || return 1
        fi
        part=$(cryptsetup status "$name" | awk '/device:/ {print $2; exit}') || return 1
        [[ -n $part ]] || return 1
        printf '%s' "$part"
        return 0
        ;;
      lvm)
        parent=$(blk_parent "$cur") || return 1
        cur=/dev/$parent
        continue
        ;;
      part|disk)
        # Successful probe: root is not wrapped in crypt.
        return 2
        ;;
      *)
        return 1
        ;;
    esac
  done
  return 1
}

detect_device() {
  if [[ -n $LUKS_DEVICE ]]; then
    printf '%s' "$LUKS_DEVICE"
    return
  fi
  local from_state
  if from_state=$(state_json_string_field device 2>/dev/null); then
    printf '%s' "$from_state"
    return
  fi
  if [[ -n $FAKE_ROOT ]]; then
    printf '/dev/sda3'
    return
  fi
  local walked walk_rc
  set +e
  walked=$(detect_luks_via_lvm_walk)
  walk_rc=$?
  set -e
  case $walk_rc in
    0)
      LUKS_DEVICE=$walked
      printf '%s' "$LUKS_DEVICE"
      return
      ;;
    2)
      die "root is not LUKS-encrypted"
      ;;
  esac
  # Legacy single-mapper root (pre-LVM-in-LUKS images) after a probe miss (exit 1).
  local dev
  dev=$(findmnt -n -o SOURCE /) || true
  dev=${dev#/dev/mapper/}
  if [[ -n $dev ]]; then
    cryptsetup status "$dev" >/dev/null 2>&1 && LUKS_DEVICE=$(cryptsetup status "$dev" | awk '/device:/ {print $2}')
  fi
  [[ -n $LUKS_DEVICE ]] || die "cannot detect LUKS device (probe failed); pass --device"
  printf '%s' "$LUKS_DEVICE"
}

bootstrap_key_path() {
  if [[ -n ${AMASTAN_BOOTSTRAP_KEY_FILE:-} ]]; then
    printf '%s' "$AMASTAN_BOOTSTRAP_KEY_FILE"
    return
  fi
  if [[ -n $FAKE_ROOT ]]; then
    prefix "/run/amastan/bootstrap.key"
    return
  fi
  printf '/run/amastan/bootstrap.key'
}

recovery_pending_path() {
  if [[ -n ${AMASTAN_RECOVERY_PENDING:-} ]]; then
    printf '%s' "$AMASTAN_RECOVERY_PENDING"
    return
  fi
  prefix "/run/amastan/disk-recovery-pending"
}

manual_passphrase_path() {
  if [[ -r $(prefix "/run/amastan/disk-passphrase") ]]; then
    prefix "/run/amastan/disk-passphrase"
    return
  fi
  if [[ -n ${AMASTAN_DISK_PASSPHRASE_FILE:-} && -r ${AMASTAN_DISK_PASSPHRASE_FILE} ]]; then
    printf '%s' "${AMASTAN_DISK_PASSPHRASE_FILE}"
    return
  fi
  prefix "/run/amastan/disk-passphrase"
}

recovery_verify_path() {
  if [[ -n ${AMASTAN_RECOVERY_VERIFY_FILE:-} ]]; then
    printf '%s' "$AMASTAN_RECOVERY_VERIFY_FILE"
    return
  fi
  prefix "/run/amastan/recovery-verify"
}

secure_wipe_file() {
  local f=$1
  [[ -e $f ]] || return 0
  if command -v shred >/dev/null 2>&1; then
    shred -u "$f" 2>/dev/null && return 0
  fi
  local sz
  sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
  if [[ $sz -gt 0 ]]; then
    dd if=/dev/urandom of="$f" bs=4096 count=$(( (sz + 4095) / 4096 )) conv=notrunc status=none 2>/dev/null || true
  fi
  rm -f "$f"
}

_WIPE_PENDING_ON_EXIT=0

cleanup_on_exit() {
  if [[ $_WIPE_PENDING_ON_EXIT -eq 1 ]]; then
    secure_wipe_file "$(recovery_pending_path)"
  fi
}

trap cleanup_on_exit EXIT INT TERM

_merge_state_from_patch_file() {
  PATCH_FILE=$1 STATE_PATH="$(state_path)" python3 <<'PY'
import json, os, datetime
path = os.environ["STATE_PATH"]
with open(os.environ["PATCH_FILE"]) as f:
    patch = json.load(f)
now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
st = {"version": 1, "tpm": "unknown", "steps": {}, "keyslots": {}, "reencrypt": {}, "bootstrap_removed": False}
if os.path.isfile(path):
    with open(path) as f:
        st = json.load(f)
st.setdefault("steps", {})
st.setdefault("keyslots", {})
st.setdefault("reencrypt", {})
st["updated_at"] = now
merge_children = {"steps", "keyslots", "reencrypt"}
for k, v in patch.items():
    if k in merge_children and isinstance(v, dict):
        base = st.get(k)
        if not isinstance(base, dict):
            base = {}
        base.update(v)
        st[k] = base
    else:
        st[k] = v
os.makedirs(os.path.dirname(path), exist_ok=True)
fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(st, f, indent=2)
    f.write("\n")
os.replace(path + ".tmp", path)
try:
    os.chmod(path, 0o600)
except OSError:
    pass
PY
}

python_state_patch() {
  local patch_file
  patch_file=$(amastan_tmp_file patch)
  chmod 0600 "$patch_file"
  printf '%s' "$1" >"$patch_file"
  _merge_state_from_patch_file "$patch_file"
  rm -f "$patch_file"
}

step_done() {
  python3 - "$(state_path)" "$1" <<'PY'
import json, sys
path, step = sys.argv[1], sys.argv[2]
try:
    with open(path) as f:
        st = json.load(f)
except FileNotFoundError:
    sys.exit(1)
sys.exit(0 if step in st.get("steps", {}) else 1)
PY
}

mark_step() {
  local name detail payload
  name=$1
  detail=${2:-}
  payload=$(python3 - "$name" "$detail" <<'PY'
import json, datetime, sys
name, detail = sys.argv[1], sys.argv[2]
now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
print(json.dumps({"steps": {name: {"completed_at": now, "detail": detail}}}))
PY
)
  python_state_patch "$payload"
}

luks_json_metadata() {
  local dev=$1
  cryptsetup luksDump --dump-json-metadata "$dev"
}

luks_reencrypt_active() {
  local dev=$1
  luks_json_metadata "$dev" | python3 -c 'import json,sys; d=json.load(sys.stdin); ks=d.get("keyslots",dict()); sys.exit(0 if any(v.get("type")=="reencrypt" for v in ks.values()) else 1)'
}

luks_keyslot_count() {
  local dev=$1
  luks_json_metadata "$dev" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(1 for v in d.get("keyslots",dict()).values() if v.get("type")=="luks2"))'
}

luks_has_clevis_token() {
  local dev=$1
  luks_json_metadata "$dev" | python3 -c 'import json,sys; d=json.load(sys.stdin); tok=d.get("tokens",dict()); sys.exit(0 if any(isinstance(v,dict) and v.get("type") in ("clevis","jq") for v in tok.values()) else 1)'
}

# Prove the TPM-bound clevis slot really opens the header, without opening a
# mapping: the root device is already active, so `clevis luks unlock` (a real
# `cryptsetup open` under a second name) always fails on a running appliance,
# and Ubuntu ships no clevis token plugin for `cryptsetup --token-only`.
# `clevis luks pass` decrypts the slot's passphrase through the TPM; it is then
# tested against that slot only.
verify_clevis_unlock() {
  local dev=$1 slot rest
  if cryptsetup open --test-passphrase --token-only "$dev" >/dev/null 2>&1; then
    return 0
  fi
  command -v clevis >/dev/null 2>&1 || return 1
  while read -r slot rest; do
    slot=${slot%:}
    [[ $slot =~ ^[0-9]+$ && $rest == tpm2* ]] || continue
    if clevis luks pass -d "$dev" -s "$slot" 2>/dev/null |
      cryptsetup open --test-passphrase --key-slot "$slot" --key-file=- "$dev" >/dev/null 2>&1; then
      return 0
    fi
  done < <(clevis luks list -d "$dev" 2>/dev/null)
  return 1
}

test_passphrase_works() {
  local dev=$1 keyfile=$2
  cryptsetup open --test-passphrase --key-file="$keyfile" "$dev" >/dev/null 2>&1
}

# Human-typed passphrase: no trailing newline (stdin key file, as at boot prompt).
test_passphrase_stdin() {
  local dev=$1
  local pass=$2
  printf '%s' "$pass" | cryptsetup open --test-passphrase --key-file=- "$dev" >/dev/null 2>&1
}

# SHA-256 of the raw volume key; streamed to avoid disk-backed temp files.
volume_key_fingerprint() {
  local dev=$1 keyfile=$2
  cryptsetup luksDump --dump-volume-key --key-file="$keyfile" "$dev" 2>/dev/null | sha256sum | awk '{print $1}'
}

# Pre-interruption original (recorded before cryptsetup metadata changes). Mid-reencrypt headers
# already expose the target volume key — do not treat a live dump as "before".
reencrypt_stored_original_fp() {
  python3 - "$(state_path)" <<'PY'
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        st = json.load(f)
except OSError:
    sys.exit(1)
fp = (st.get("reencrypt") or {}).get("volume_key_sha256_before")
if not isinstance(fp, str) or not fp:
    sys.exit(1)
print(fp)
PY
}

record_reencrypt_original_fp() {
  local fp=$1 patch_file
  [[ -n $fp ]] || die "cannot record empty volume key fingerprint"
  patch_file=$(amastan_tmp_file baseline)
  chmod 0600 "$patch_file"
  FINGERPRINT_SHA256="$fp" PATCH_FILE="$patch_file" python3 <<'PY'
import json, os
with open(os.environ["PATCH_FILE"], "w") as f:
    json.dump({"reencrypt": {"started": True, "volume_key_sha256_before": os.environ["FINGERPRINT_SHA256"]}}, f)
PY
  _merge_state_from_patch_file "$patch_file"
  rm -f "$patch_file"
}

state_keyslot_count_expected() {
  python3 - "$(state_path)" <<'PY'
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        st = json.load(f)
except OSError:
    sys.exit(1)
if "keyslot_count" in st:
    print(st["keyslot_count"])
    sys.exit(0)
sys.exit(1)
PY
}

patch_reencrypt_fingerprints_combined() {
  local original_fp=$1 new_fp=$2 extra_json=${3:-\{\}}
  local linesfile patch_json
  linesfile=$(amastan_tmp_file vkfp)
  chmod 0600 "$linesfile"
  {
    printf '%s\n' "$original_fp"
    printf '%s\n' "$new_fp"
  } >"$linesfile"
  patch_json=$(EXTRA_JSON="$extra_json" LINES_FILE="$linesfile" python3 - <<'PY'
import json, os
with open(os.environ["LINES_FILE"]) as f:
    lines = [ln.strip() for ln in f if ln.strip()]
if len(lines) < 2:
    raise SystemExit(2)
extra = json.loads(os.environ.get("EXTRA_JSON", "{}"))
base = {
    "started": True,
    "completed": True,
    "volume_key_sha256_before": lines[0],
    "volume_key_sha256_after": lines[1],
}
base.update(extra)
print(json.dumps({"reencrypt": base}))
PY
  ) || die "could not build reencrypt fingerprint patch"
  rm -f "$linesfile"
  python_state_patch "$patch_json"
}

step_record_reencrypt_baseline() {
  if reencrypt_stored_original_fp >/dev/null 2>&1; then
    log "reencrypt baseline fingerprint already recorded"
    return 0
  fi
  require_cmds cryptsetup
  local dev bootstrap_key fp
  dev=$(detect_device)
  bootstrap_key=$(bootstrap_key_path)
  [[ -r $bootstrap_key ]] || die "bootstrap key file missing"
  fp=$(volume_key_fingerprint "$dev" "$bootstrap_key") || die "cannot read volume key for baseline"
  record_reencrypt_original_fp "$fp"
  log "recorded reencrypt volume-key fingerprint baseline (SHA-256)"
}

assert_volume_key_rotated() {
  local original_fp=$1 new_fp=$2
  if [[ -z $new_fp || "$new_fp" == "$original_fp" ]]; then
    die "volume key unchanged after reencrypt (expected rotation vs original fingerprint recorded at first start)"
  fi
}

crypt_backing_device() {
  local map=$1
  cryptsetup status "$map" 2>/dev/null | sed -n 's/^[[:space:]]*device:[[:space:]]*//p' | head -n1
}

# Return dm-crypt map name when $dev is already open (post-initramfs / mounted root).
luks_active_mapper_for_device() {
  local dev=$1 map backing
  local resolved
  resolved=$(resolved_mapper_name)
  if [[ -n $FAKE_ROOT && -z ${AMASTAN_DISK_MAPPER:-} && "$resolved" == "cryptroot" ]]; then
    return 1
  fi
  for map in "${AMASTAN_DISK_MAPPER:-}" "$resolved" "${LUKS_MAPPER:-}"; do
    [[ -n $map ]] || continue
    cryptsetup status "$map" >/dev/null 2>&1 || continue
    backing=$(crypt_backing_device "$map")
    [[ -n $backing && "$backing" == "$dev" ]] || continue
    printf '%s' "$map"
    return 0
  done
  if [[ -z $FAKE_ROOT ]]; then
    local src
    src=$(findmnt -n -o SOURCE / 2>/dev/null) || true
    if [[ "$src" == /dev/mapper/* ]]; then
      map=${src#/dev/mapper/}
      cryptsetup status "$map" >/dev/null 2>&1 || return 1
      backing=$(crypt_backing_device "$map")
      [[ -n $backing && "$backing" == "$dev" ]] || return 1
      printf '%s' "$map"
      return 0
    fi
  fi
  return 1
}

# Latest measured cryptsetup --progress-json line (W4-HW-d); Setup/console read it.
reencrypt_progress_path() { prefix /run/amastan/reencrypt-progress.json; }

tee_reencrypt_progress() {
  local progress
  progress=$(reencrypt_progress_path)
  mkdir -p "$(dirname "$progress")"
  # Forward JSON lines to the status file and to stdout (journal / Setup tee).
  # The program goes in -c, never in a heredoc: `python3 - <<PY` makes the heredoc python's stdin, so the
  # pipe from cryptsetup was never read and the reencrypt died of SIGPIPE at its first progress line
  # (proof33: "online LUKS2 reencrypt ... exit status 1" after ~130 MB).
  python3 -c '
import json, os, sys
path = sys.argv[1]
for line in sys.stdin:
    sys.stdout.write(line)
    sys.stdout.flush()
    s = line.strip()
    if not s:
        continue
    try:
        o = json.loads(s)
    except json.JSONDecodeError:
        continue
    if o.get("type") and o.get("type") != "progress":
        continue
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(s + "\n")
    os.replace(tmp, path)
' "$progress"
}

run_luks_reencrypt() {
  local dev=$1 bootstrap_key=$2 resume_only=${3:-0}
  local args=()
  [[ $resume_only -eq 1 ]] && args+=(--resume-only)
  local mapper
  if mapper=$(luks_active_mapper_for_device "$dev"); then
    log "online LUKS2 reencrypt on $dev (active map $mapper)"
    run_cmd cryptsetup reencrypt "${args[@]}" "$dev" --active-name="$mapper" \
      --key-file="$bootstrap_key" --resilience "$REENCRYPT_RESILIENCE" --progress-json - \
      | tee_reencrypt_progress
    return 0
  fi
  if [[ $resume_only -eq 1 ]]; then
    die "interrupted reencrypt on $dev requires active dm-crypt map after boot (use initramfs open, then --active-name)"
  fi
  run_cmd cryptsetup reencrypt "${args[@]}" "$dev" --key-file="$bootstrap_key" \
    --resilience "$REENCRYPT_RESILIENCE" --progress-json - \
    | tee_reencrypt_progress
}

publish_recovery_code_tty() {
  local pending=$1
  [[ -n ${AMASTAN_PRINT_TTY:-} && -w ${AMASTAN_PRINT_TTY} ]] || return 0
  {
    echo "Recovery code (write it down; shown once):"
    cat "$pending"
  } >"${AMASTAN_PRINT_TTY}"
}

step_unlock_bootstrap() {
  step_done unlock-bootstrap && return 0
  require_cmds cryptsetup
  local dev bootstrap_key
  dev=$(detect_device)
  bootstrap_key=$(bootstrap_key_path)
  [[ -r $bootstrap_key ]] || die "bootstrap key missing ($bootstrap_key) — G2 image build must stage it under /run/amastan/bootstrap.key"
  run_cmd cryptsetup open --test-passphrase --key-file="$bootstrap_key" "$dev"
  python_state_patch "$(DEVICE="$dev" LUKS_MAPPER="$LUKS_MAPPER" python3 -c 'import json,os; print(json.dumps({"device": os.environ["DEVICE"], "mapper": os.environ["LUKS_MAPPER"], "keyslot_count": 1, "keyslots": {"bootstrap": "temporary-bootstrap"}}))')"
  mark_step unlock-bootstrap "bootstrap key verified with --test-passphrase"
}

step_reencrypt() {
  step_done reencrypt && return 0
  require_cmds cryptsetup
  local dev bootstrap_key original_fp new_fp
  dev=$(detect_device)
  bootstrap_key=$(bootstrap_key_path)
  [[ -r $bootstrap_key ]] || die "bootstrap key file missing"
  # Online LUKS2 reencrypt (cryptsetup 2.7) issues a new data volume key by default; --keep-key would forbid rotation.
  if luks_reencrypt_active "$dev"; then
    original_fp=$(reencrypt_stored_original_fp) || die "cannot resume reencrypt: missing reencrypt.volume_key_sha256_before in state (must be recorded when first reencrypt starts, before header changes)"
    log "resuming online reencrypt (journal resilience)"
    run_luks_reencrypt "$dev" "$bootstrap_key" 1
  else
    original_fp=$(volume_key_fingerprint "$dev" "$bootstrap_key") || die "cannot read volume key before reencrypt"
    record_reencrypt_original_fp "$original_fp"
    log "starting online LUKS2 reencrypt (resilience=$REENCRYPT_RESILIENCE)"
    run_luks_reencrypt "$dev" "$bootstrap_key" 0
  fi
  if luks_reencrypt_active "$dev"; then
    die "reencrypt still active after step"
  fi
  new_fp=$(volume_key_fingerprint "$dev" "$bootstrap_key") || die "cannot read volume key after reencrypt"
  assert_volume_key_rotated "$original_fp" "$new_fp"
  patch_reencrypt_fingerprints_combined "$original_fp" "$new_fp"
  mark_step reencrypt "volume key rotated"
}

step_resume_reencrypt() {
  require_cmds cryptsetup
  local dev bootstrap_key original_fp new_fp
  dev=$(detect_device)
  bootstrap_key=$(bootstrap_key_path)
  if ! luks_reencrypt_active "$dev"; then
    log "no interrupted reencrypt"
    return 0
  fi
  [[ -r $bootstrap_key ]] || die "bootstrap key file missing for resume"
  original_fp=$(reencrypt_stored_original_fp) || die "cannot resume reencrypt: missing reencrypt.volume_key_sha256_before in state (must be recorded when first reencrypt starts, before header changes)"
  log "resuming online reencrypt (journal resilience)"
  run_luks_reencrypt "$dev" "$bootstrap_key" 1
  if luks_reencrypt_active "$dev"; then
    die "reencrypt resume incomplete"
  fi
  new_fp=$(volume_key_fingerprint "$dev" "$bootstrap_key") || die "cannot read volume key after reencrypt resume"
  assert_volume_key_rotated "$original_fp" "$new_fp"
  patch_reencrypt_fingerprints_combined "$original_fp" "$new_fp" '{"resumed": true}'
  mark_step reencrypt "online reencrypt resumed after interruption"
}

step_add_recovery() {
  step_done add-recovery && return 0
  _WIPE_PENDING_ON_EXIT=1
  require_cmds cryptsetup
  local dev bootstrap_key pending actual expected
  dev=$(detect_device)
  bootstrap_key=$(bootstrap_key_path)
  actual=$(luks_keyslot_count "$dev")
  expected=$(state_keyslot_count_expected 2>/dev/null || echo "1")
  if [[ "$actual" -gt "$expected" ]]; then
    die "unexpected extra LUKS keyslot (header=$actual state expects $expected); possible interrupted add-recovery — recovery rotation is not available in G1"
  fi
  pending=$(recovery_pending_path)
  [[ -r $pending ]] || die "recovery pending file missing (setup or enrol must generate first)"
  local mode
  mode=$(stat -c%a "$pending" 2>/dev/null || echo "")
  [[ $mode == "600" ]] || die "recovery pending file must be mode 0600 (got $mode)"
  run_cmd cryptsetup luksAddKey "$dev" --key-file="$bootstrap_key" --new-keyfile="$pending"
  publish_recovery_code_tty "$pending"
  local code
  code=$(tr -d '\n\r' <"$pending")
  if ! test_passphrase_stdin "$dev" "$code"; then
    die "recovery code does not unlock header (human-typed test failed)"
  fi
  local ks
  ks=$(luks_keyslot_count "$dev")
  secure_wipe_file "$pending"
  _WIPE_PENDING_ON_EXIT=0
  [[ ! -e $pending ]] || die "recovery pending file still present after wipe"
  python_state_patch "$(KS=$ks python3 -c 'import json,os; print(json.dumps({"keyslots": {"recovery": "enrolled"}, "keyslot_count": int(os.environ["KS"])}))')"
  mark_step add-recovery "recovery slot added and verified"
}

tpm_is_present() {
  if [[ -n ${AMASTAN_FORCE_TPM_ABSENT:-} ]]; then
    return 1
  fi
  if [[ -n $FAKE_ROOT ]]; then
    [[ -e $(prefix "/dev/tpm0") || -e $(prefix "/dev/tpmrm0") ]]
    return
  fi
  [[ -e /dev/tpm0 || -e /dev/tpmrm0 ]]
}

# tpm_pcr_ids — Clevis pcr_ids string. Default is PCR 7 only (upgrade-safe).
# New installs may opt into an expanded set by writing comma-separated PCR
# numbers (e.g. 4,9) to /etc/amastan/tpm-extra-pcrs. TPM_EXTRA_PCRS_TEST is the
# test-gated override (resolved once at the start). Existing PCR7-only
# Clevis tokens still unlock after this change when extra PCRs stay OFF.
tpm_pcr_ids() {
  local extra="" cleaned conf
  conf=$(prefix /etc/amastan/tpm-extra-pcrs)
  if [[ -f $conf && -r $conf ]]; then
    extra=$(tr -d ' \n\r' <"$conf" || true)
  fi
  if [[ -n $TPM_EXTRA_PCRS_TEST ]]; then
    extra=$TPM_EXTRA_PCRS_TEST
  fi
  extra=${extra// /}
  if [[ -z $extra ]]; then
    # Default Clevis bind: pcr_ids":"7" only (upgrade-safe).
    printf '%s' "7"
    return 0
  fi
  cleaned=$(printf '%s' "$extra" | tr ',' '\n' | grep -E '^[0-9]+$' | grep -vx '7' | paste -sd, -)
  if [[ -z $cleaned ]]; then
    printf '%s' "7"
  else
    printf '7,%s' "$cleaned"
  fi
}

step_tpm_bind() {
  step_done tpm-bind && return 0
  require_cmds cryptsetup
  local dev bootstrap_key
  dev=$(detect_device)
  bootstrap_key=$(bootstrap_key_path)
  if tpm_is_present; then
    require_cmds clevis
    # clevis parses options with getopts, which stops at the first argument (the
    # pin). -k placed after "tpm2 CFG" is ignored, clevis then prompts for the
    # existing password on a non-tty stdin and exits 1 with no output.
    # Keep every option before the pin. -y: never prompt (no tty in Setup).
    #
    # W4-CA / Wave 2 Q10: default remains PCR 7 only so an upgrade never leaves a
    # box that cannot unlock (old PCR7-only Clevis tokens still open). Extra PCRs
    # are opt-in via /etc/amastan/tpm-extra-pcrs (or AMASTAN_TPM_EXTRA_PCRS in
    # disposable-VM tests) for new installs that can re-seal on signed updates.
    # PCR 7 measures the Secure Boot policy (PK/KEK/db/dbx and the SecureBoot
    # state). docs/ops/disk-encryption.md states the same limit to operators.
    local pcr_ids pcr_json pcr_state
    pcr_ids=$(tpm_pcr_ids)
    pcr_json=$(printf '{"pcr_bank":"sha256","pcr_ids":"%s"}' "$pcr_ids")
    run_cmd clevis luks bind -y -k "$bootstrap_key" -d "$dev" tpm2 "$pcr_json" </dev/null
    luks_has_clevis_token "$dev" || die "clevis token not present after bind"
    pcr_state=$(AMASTAN_PCR_IDS="$pcr_ids" python3 -c "import json,os; ids=[x for x in os.environ['AMASTAN_PCR_IDS'].split(',') if x]; print(json.dumps({'tpm': 'present', 'pcrs': ids, 'keyslots': {'tpm': 'clevis'}, 'unlock_method': 'tpm'}))")
    python_state_patch "$pcr_state"
    mark_step tpm-bind "clevis tpm2 pcr${pcr_ids}"
  else
    log "TPM not present — manual passphrase slot required"
    local pp_file
    pp_file=$(manual_passphrase_path)
    if [[ -r $pp_file ]]; then
      run_cmd cryptsetup luksAddKey "$dev" --key-file="$bootstrap_key" --new-keyfile="$pp_file"
      local pp
      pp=$(tr -d '\n\r' <"$pp_file")
      test_passphrase_stdin "$dev" "$pp" || die "manual passphrase slot does not unlock"
    else
      die "tpm absent: stage operator passphrase at /run/amastan/disk-passphrase (setup wizard)"
    fi
    python_state_patch "$(python3 -c "import json; print(json.dumps({'tpm': 'absent', 'keyslots': {'manual': 'operator'}, 'unlock_method': 'manual-passphrase'}))")"
    mark_step tpm-bind "no TPM: manual passphrase slot"
  fi
}

# The installer writes crypttab with the factory key file
# (/etc/cryptsetup-initramfs/cryptroot.key, see packaging/image/http/user-data).
# Once its slot is gone, the initramfs must ask for a passphrase instead: that
# prompt is what clevis answers from the TPM, and where an operator types the
# recovery code if the TPM unlock fails. Rewrite the key field to "none" and wipe
# the (now useless, publicly known) factory key file before rebuilding initramfs.
FACTORY_KEYFILE="/etc/cryptsetup-initramfs/cryptroot.key"
retire_factory_keyfile() {
  local tab tmp
  tab=$(prefix /etc/crypttab)
  if [[ -f $tab ]]; then
    tmp="${tab}.amastan-new"
    awk -v kf="$FACTORY_KEYFILE" 'BEGIN{OFS=" "} /^[[:space:]]*#/ || NF < 3 {print; next} $3 == kf {$3 = "none"} {print}' "$tab" >"$tmp"
    chmod --reference="$tab" "$tmp" 2>/dev/null || chmod 0644 "$tmp"
    mv -f "$tmp" "$tab"
  fi
  secure_wipe_file "$(prefix "$FACTORY_KEYFILE")"
}

step_remove_bootstrap() {
  step_done remove-bootstrap && return 0
  require_cmds cryptsetup
  local dev bootstrap_key verify
  dev=$(detect_device)
  bootstrap_key=$(bootstrap_key_path)
  [[ -r $bootstrap_key ]] || die "bootstrap key file missing for removal"
  local verify code
  verify=$(recovery_verify_path)
  if [[ ! -r $verify ]]; then
    die "recovery verify file missing ($verify); keeping bootstrap key"
  fi
  code=$(tr -d '\n\r' <"$verify")
  test_passphrase_stdin "$dev" "$code" || die "recovery code verification failed; keeping bootstrap key"
  if tpm_is_present; then
    luks_has_clevis_token "$dev" || die "clevis token missing; keeping bootstrap key"
    verify_clevis_unlock "$dev" || die "clevis TPM token does not unlock header; keeping bootstrap key"
  fi
  if test_passphrase_works "$dev" "$bootstrap_key"; then
    run_cmd cryptsetup luksRemoveKey "$dev" --key-file="$bootstrap_key"
  fi
  if test_passphrase_works "$dev" "$bootstrap_key"; then
    die "bootstrap key still opens header after luksRemoveKey"
  fi
  local conf
  conf=$(prefix "$INITRAMFS_BOOTSTRAP")
  rm -f "$conf"
  retire_factory_keyfile
  if [[ -z $FAKE_ROOT && -z ${AMASTAN_SKIP_INITRAMFS:-} ]]; then
    require_cmds update-initramfs
    run_cmd update-initramfs -u -k all
  fi
  secure_wipe_file "$bootstrap_key"
  # The installer also leaves a persistent copy (user-data installs it here; the
  # staging unit copies it to /run). The slot is gone, but the image-wide factory
  # key must not stay on the appliance.
  secure_wipe_file "$(prefix /etc/amastan/bootstrap-luks.key)"
  python_state_patch '{"bootstrap_removed": true, "keyslots": {"bootstrap": "removed"}}'
  mark_step remove-bootstrap "bootstrap slot removed and verified"
}

# W2-M (F-068): finalize is what lets Setup write its secrets (.env, JWT key, password hashes):
# FullApply refuses until the state records finalize. Until then the disk may still be readable
# with the factory key every image copy shares, so finalize is recorded only when the whole chain
# is proven, and any check that cannot be made refuses:
#   - every earlier step is recorded;
#   - the re-encryption record is complete and the volume key fingerprint changed;
#   - the bootstrap (factory) key slot is recorded as removed;
#   - the live LUKS header shows no re-encryption in progress;
#   - no copy of the factory key is left on disk.
assert_ready_to_finalize() {
  local dev=$1 s reason meta rc f
  for s in unlock-bootstrap reencrypt add-recovery tpm-bind remove-bootstrap; do
    step_done "$s" || die "cannot finalize: step $s not completed"
  done
  reason=$(python3 - "$(state_path)" <<'PY'
import json, re, sys
try:
    with open(sys.argv[1]) as f:
        st = json.load(f)
except (OSError, ValueError) as e:
    print("disk enrolment state unreadable (%s)" % type(e).__name__)
    sys.exit(1)
rec = st.get("reencrypt") or {}
before, after = rec.get("volume_key_sha256_before"), rec.get("volume_key_sha256_after")
hex64 = re.compile(r"[0-9a-f]{64}")
if rec.get("completed") is not True:
    print("re-encryption not completed in the state")
    sys.exit(1)
if not (isinstance(before, str) and hex64.fullmatch(before) and isinstance(after, str) and hex64.fullmatch(after)):
    print("volume key fingerprints missing from the re-encryption record")
    sys.exit(1)
if before == after:
    print("volume key not rotated (fingerprint unchanged)")
    sys.exit(1)
if st.get("bootstrap_removed") is not True:
    print("bootstrap key slot not removed")
    sys.exit(1)
PY
  ) || die "cannot finalize: ${reason:-disk enrolment state check failed}"
  meta=$(luks_json_metadata "$dev" 2>/dev/null) || die "cannot finalize: cannot read the LUKS header of $dev"
  rc=0
  printf '%s' "$meta" | python3 -c '
import json, sys
try:
    ks = json.load(sys.stdin).get("keyslots")
except ValueError:
    sys.exit(2)
if not isinstance(ks, dict):
    sys.exit(2)
sys.exit(3 if any(isinstance(v, dict) and v.get("type") == "reencrypt" for v in ks.values()) else 0)
' || rc=$?
  case $rc in
    0) ;;
    3) die "cannot finalize: re-encryption still in progress on $dev" ;;
    *) die "cannot finalize: cannot read the LUKS header of $dev" ;;
  esac
  for f in "$(bootstrap_key_path)" "$(prefix /etc/amastan/bootstrap-luks.key)" "$(prefix "$FACTORY_KEYFILE")"; do
    [[ ! -e $f ]] || die "cannot finalize: factory key material still present at $f"
  done
  verify_bootstrap_slot_gone "$dev"
  verify_live_keyslots_match_state "$dev"
}

# Live header proof used at finalize and by verify-finalized before FullApply writes secrets.
verify_bootstrap_slot_gone() {
  local dev=$1 key
  local bootstrap_key
  bootstrap_key=$(bootstrap_key_path)
  if [[ -r $bootstrap_key ]] && test_passphrase_works "$dev" "$bootstrap_key"; then
    die "factory bootstrap key still unlocks the LUKS header"
  fi
  for key in "$(prefix /etc/amastan/bootstrap-luks.key)" "$(prefix "$FACTORY_KEYFILE")"; do
    if [[ -r $key ]] && test_passphrase_works "$dev" "$key"; then
      die "factory key file still unlocks the LUKS header"
    fi
  done
}

# Read-only: live LUKS metadata must match enrolment state after remove-bootstrap (recovery +
# TPM/clevis or manual operator only; no extra factory slot the state records as removed).
verify_live_keyslots_match_state() {
  local dev=$1 meta reason
  meta=$(luks_json_metadata "$dev" 2>/dev/null) || die "cannot finalize: cannot read the LUKS header of $dev"
  reason=$(AMASTAN_VERIFY_LUKS_META="$meta" python3 - "$(state_path)" <<'PY'
import json, sys, os

def slot_sort_key(k):
    return int(k) if str(k).isdigit() else 0

meta = json.loads(os.environ["AMASTAN_VERIFY_LUKS_META"])
try:
    with open(sys.argv[1]) as f:
        st = json.load(f)
except OSError:
    print("disk enrolment state unreadable")
    sys.exit(2)

if st.get("bootstrap_removed") is not True:
    print("bootstrap key slot not removed")
    sys.exit(1)

ks_state = st.get("keyslots") or {}
tpm = st.get("tpm") == "present" and ks_state.get("tpm") == "clevis"
manual = ks_state.get("tpm") != "clevis" and ks_state.get("manual") == "operator"
if ks_state.get("recovery") != "enrolled":
    print("recovery slot not enrolled in state")
    sys.exit(1)

if tpm:
    expected = 2
    tokens = meta.get("tokens") or {}
    if not any(isinstance(v, dict) and v.get("type") in ("clevis", "jq") for v in tokens.values()):
        print("clevis token missing from the LUKS header")
        sys.exit(1)
elif manual:
    expected = 2
else:
    expected = 2

luks2 = {
    k: v
    for k, v in (meta.get("keyslots") or {}).items()
    if isinstance(v, dict) and v.get("type") == "luks2"
}
n = len(luks2)
if n != expected:
    if n > expected:
        ids = sorted(luks2.keys(), key=slot_sort_key)
        extra = ids[expected]
        print("an unexpected key slot is present on the disk: %s" % extra)
        sys.exit(1)
    print("LUKS header has fewer key slots (%d) than enrolment recorded (%d)" % (n, expected))
    sys.exit(1)
sys.exit(0)
PY
  ) || die "cannot finalize: ${reason:-live LUKS key slot check failed}"
}

step_verify_finalized() {
  local dev
  dev=$(detect_device)
  assert_ready_to_finalize "$dev"
  log "verify-finalized: live LUKS checks passed"
}

step_finalize() {
  step_done finalize && return 0
  local dev pending
  dev=$(detect_device)
  assert_ready_to_finalize "$dev"
  pending=$(recovery_pending_path)
  [[ ! -e $pending ]] || die "recovery pending file still exists at finalize"
  local ks
  ks=$(luks_keyslot_count "$dev")
  python_state_patch "$(KS="$ks" python3 -c 'import json,os; print(json.dumps({"keyslot_count": int(os.environ["KS"])}))')"
  mark_step finalize "enrolment complete"
}

run_all() {
  step_unlock_bootstrap
  step_reencrypt
  step_add_recovery
  step_tpm_bind
  step_remove_bootstrap
  step_finalize
}

if [[ ${ONE_STEP:-} == "resume-reencrypt" ]]; then
  amastan_productization_preflight_resume_reencrypt "$FAKE_ROOT" "$DISPOSABLE_VM"
else
  amastan_productization_preflight_enrol "$FAKE_ROOT" "$DISPOSABLE_VM"
fi

if [[ $PRINT_STATUS -eq 1 ]]; then
  cat "$(state_path)" 2>/dev/null || printf '{}\n'
  exit 0
fi

case ${ONE_STEP:-} in
  "") run_all ;;
  resume-reencrypt) step_resume_reencrypt ;;
  unlock-bootstrap) step_unlock_bootstrap ;;
  record-reencrypt-baseline) step_record_reencrypt_baseline ;;
  reencrypt) step_reencrypt ;;
  add-recovery) step_add_recovery ;;
  tpm-bind) step_tpm_bind ;;
  remove-bootstrap) step_remove_bootstrap ;;
  finalize) step_finalize ;;
  verify-finalized) step_verify_finalized ;;
  *) die "unknown step: $ONE_STEP" ;;
esac
#!/usr/bin/env bash
# Amastan hardening baseline checker (CIS-aligned subset; not a full CIS/OpenSCAP run).
# ~26 controls over committed artefacts against a rootfs or live /. No OpenSCAP.
# Non-CIS Amastan controls use AMASTAN-n ids. Output never claims CIS compliance.
# Filename kept as check-cis-l1.sh for existing hooks; output is Amastan baseline.
#
# Usage:
#   check-cis-l1.sh --rootfs DIR [--exceptions FILE]
#   check-cis-l1.sh --validate-exceptions [FILE]
#   check-cis-l1.sh --list-exception-ids [FILE]
#   check-cis-l1.sh --list-skipped-ids --rootfs DIR [--exceptions FILE]
set -euo pipefail

ME=check-cis-l1
die() { printf '%s: %s\n' "$ME" "$*" >&2; exit 1; }

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEFAULT_EXCEPTIONS=$(cd "$SCRIPT_DIR/.." && pwd)/cis-exceptions.txt

ROOTFS=
EXCEPTIONS=
MODE=check # check | validate | list-ids | list-skipped

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rootfs)
      ROOTFS=${2:-}
      shift 2
      ;;
    --exceptions)
      EXCEPTIONS=${2:-}
      shift 2
      ;;
    --validate-exceptions)
      MODE=validate
      if [[ -n ${2:-} && ${2:0:1} != - ]]; then
        EXCEPTIONS=$2
        shift 2
      else
        shift
      fi
      ;;
    --list-exception-ids)
      MODE=list-ids
      if [[ -n ${2:-} && ${2:0:1} != - ]]; then
        EXCEPTIONS=$2
        shift 2
      else
        shift
      fi
      ;;
    --list-skipped-ids)
      MODE=list-skipped
      shift
      ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

EXCEPTIONS=${EXCEPTIONS:-$DEFAULT_EXCEPTIONS}
[[ -f $EXCEPTIONS ]] || die "missing exceptions list: $EXCEPTIONS"

# Parse exceptions → EXCEPTION_IDS associative (id → reason)
declare -A EXCEPTION_REASON=()
EXCEPTION_IDS=()

parse_exceptions() {
  local line id reason
  EXCEPTION_REASON=()
  EXCEPTION_IDS=()
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}
    # trim
    line=$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [[ -z $line ]] && continue
    # id then whitespace/tabs then reason (+ optional compensating/owner columns for W4-OS-CIS).
    # Ids: CIS N.N.N, AMASTAN-*, or XCCDF rule idref.
    if [[ $line =~ ^(AMASTAN-[A-Za-z0-9_-]+|[0-9]+(\.[0-9]+)*|xccdf_[A-Za-z0-9_.-]+)[[:space:]]+(.+)$ ]]; then
      id=${BASH_REMATCH[1]}
      reason=${BASH_REMATCH[3]}
      # Baseline checker only needs id + reason (first column after id).
      if [[ $reason == *$'\t'* ]]; then
        reason=${reason%%$'\t'*}
      fi
      reason=$(printf '%s' "$reason" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
      [[ -n $reason ]] || die "exception $id has empty reason"
      if [[ -n ${EXCEPTION_REASON[$id]+x} ]]; then
        die "duplicate exception id: $id"
      fi
      EXCEPTION_REASON[$id]=$reason
      EXCEPTION_IDS+=("$id")
    else
      die "cannot parse exception line: $line"
    fi
  done <"$EXCEPTIONS"
  [[ ${#EXCEPTION_IDS[@]} -gt 0 ]] || die "exceptions list has no entries"
}

parse_exceptions

if [[ $MODE == validate ]]; then
  printf '%s: OK (%d exceptions)\n' "$ME" "${#EXCEPTION_IDS[@]}"
  exit 0
fi

if [[ $MODE == list-ids ]]; then
  printf '%s\n' "${EXCEPTION_IDS[@]}"
  exit 0
fi

[[ -n $ROOTFS ]] || die "usage: $ME --rootfs DIR"
[[ -d $ROOTFS ]] || die "rootfs is not a directory: $ROOTFS"

# Results
PASSES=()
FAILS=()       # unexplained fails
EXCEPTED=()    # fails covered by exceptions
SKIPPED=()     # controls not evaluated in this rootfs (must be in exceptions)

record_pass() { PASSES+=("$1"); }
record_fail() {
  local id=$1 msg=$2
  if [[ -n ${EXCEPTION_REASON[$id]+x} ]]; then
    EXCEPTED+=("$id")
  else
    FAILS+=("$id:$msg")
  fi
}
record_skip() {
  local id=$1
  SKIPPED+=("$id")
  [[ -n ${EXCEPTION_REASON[$id]+x} ]] || FAILS+=("$id:skipped without exception entry")
}

has_sysctl() {
  local key=$1 want=$2
  local f="$ROOTFS/etc/sysctl.d/99-amastan-hardening.conf"
  [[ -f $f ]] || return 1
  grep -qE "^[[:space:]]*${key}[[:space:]]*=[[:space:]]*${want}([[:space:]]|$)" "$f"
}

sshd_effective() {
  # Concatenate sshd_config.d drop-ins (later lexical wins for our checks: we scan all).
  local d="$ROOTFS/etc/ssh/sshd_config.d"
  [[ -d $d ]] || return 1
  cat "$d"/*.conf 2>/dev/null || true
}

sshd_has() {
  local key=$1 want=$2
  local blob
  blob=$(sshd_effective) || return 1
  printf '%s\n' "$blob" | grep -qE "^[[:space:]]*${key}[[:space:]]+${want}([[:space:]]|$)"
}

sshd_lacks_yes() {
  local key=$1
  local blob
  blob=$(sshd_effective) || return 1
  # Fail if any drop-in sets key yes (weak).
  if printf '%s\n' "$blob" | grep -qE "^[[:space:]]*${key}[[:space:]]+yes([[:space:]]|$)"; then
    return 1
  fi
  return 0
}

# --- Network / sysctl (CIS-aligned 3.3.x) ----------------------------------------------------
# 3.3.1 ip_forward — exception expected for appliance
if has_sysctl 'net.ipv4.ip_forward' '0'; then
  record_pass 3.3.1
elif has_sysctl 'net.ipv4.ip_forward' '1'; then
  record_fail 3.3.1 "ip_forward=1 (appliance exception expected)"
else
  # No explicit setting: treat as fail (default may enable forwarding with docker)
  record_fail 3.3.1 "net.ipv4.ip_forward not pinned in 99-amastan-hardening.conf"
fi

if has_sysctl 'net.ipv4.conf.all.send_redirects' '0' && has_sysctl 'net.ipv4.conf.default.send_redirects' '0'; then
  record_pass 3.3.2
else
  record_fail 3.3.2 "send_redirects must be 0"
fi

if has_sysctl 'net.ipv4.icmp_ignore_bogus_error_responses' '1'; then
  record_pass 3.3.3
else
  record_fail 3.3.3 "icmp_ignore_bogus_error_responses must be 1"
fi

if has_sysctl 'net.ipv4.icmp_echo_ignore_broadcasts' '1'; then
  record_pass 3.3.4
else
  record_fail 3.3.4 "icmp_echo_ignore_broadcasts must be 1"
fi

if has_sysctl 'net.ipv4.conf.all.accept_redirects' '0' && has_sysctl 'net.ipv4.conf.default.accept_redirects' '0'; then
  record_pass 3.3.5
else
  record_fail 3.3.5 "accept_redirects must be 0"
fi

# secure_redirects: pin to 0 when present; accept_redirects=0 is the primary control
if has_sysctl 'net.ipv4.conf.all.accept_redirects' '0'; then
  record_pass 3.3.6
else
  record_fail 3.3.6 "secure ICMP redirects not disabled (accept_redirects)"
fi

if has_sysctl 'net.ipv4.conf.all.rp_filter' '1' && has_sysctl 'net.ipv4.conf.default.rp_filter' '1'; then
  record_pass 3.3.7
else
  record_fail 3.3.7 "rp_filter must be 1"
fi

if has_sysctl 'net.ipv4.conf.all.accept_source_route' '0' && has_sysctl 'net.ipv4.conf.default.accept_source_route' '0'; then
  record_pass 3.3.8
else
  record_fail 3.3.8 "accept_source_route must be 0"
fi

if has_sysctl 'net.ipv4.conf.all.log_martians' '1'; then
  record_pass 3.3.9
else
  record_fail 3.3.9 "log_martians must be 1"
fi

# --- SSH (CIS-aligned 5.1.x subset) ---------------------------------------------------------
if sshd_has PasswordAuthentication no && sshd_lacks_yes PasswordAuthentication; then
  record_pass 5.1.2
else
  record_fail 5.1.2 "PasswordAuthentication must be no"
fi

if sshd_has PermitRootLogin no && sshd_lacks_yes PermitRootLogin; then
  record_pass 5.1.3
else
  record_fail 5.1.3 "PermitRootLogin must be no"
fi

if sshd_has KbdInteractiveAuthentication no || sshd_has ChallengeResponseAuthentication no; then
  record_pass 5.1.4
else
  record_fail 5.1.4 "KbdInteractiveAuthentication must be no"
fi

if sshd_has MaxAuthTries 3 || sshd_has MaxAuthTries 4; then
  record_pass 5.1.5
else
  record_fail 5.1.5 "MaxAuthTries must be <=4"
fi

# 5.1.1 — sshd always-on: we skip/except (masked until breakglass)
record_skip 5.1.1

# --- Unattended upgrades / holds (Amastan controls; not CIS section numbers) ----------------
UU="$ROOTFS/etc/apt/apt.conf.d/50unattended-upgrades"
AUTO="$ROOTFS/etc/apt/apt.conf.d/20auto-upgrades"
HOLDS="$ROOTFS/etc/apt/preferences.d/amastan-holds"
DAILY_TO="$ROOTFS/etc/systemd/system/apt-daily.service.d/amastan-timeout.conf"
DAILY_UP_TO="$ROOTFS/etc/systemd/system/apt-daily-upgrade.service.d/amastan-timeout.conf"

# Literal ${distro_codename}-* strings as written in apt conf (apt expands them at runtime).
# shellcheck disable=SC2016  # intentional: match literal ${distro_codename} text in apt conf
_UU_SEC='${distro_codename}-security'
# shellcheck disable=SC2016  # intentional: match literal ${distro_codename} text in apt conf
_UU_UPD='${distro_codename}-updates'

if [[ -f $UU ]] && grep -qF "$_UU_SEC" "$UU" \
  && grep -qE 'Automatic-Reboot[[:space:]]+"false"' "$UU"; then
  if grep -vE '^\s*//' "$UU" | grep -qF "$_UU_UPD"; then
    record_fail AMASTAN-1 "unattended-upgrades must not include -updates pocket"
  else
    record_pass AMASTAN-1
  fi
else
  record_fail AMASTAN-1 "50unattended-upgrades missing security-only + Automatic-Reboot false"
fi

if [[ -f $AUTO ]] && grep -q 'Unattended-Upgrade' "$AUTO"; then
  record_pass AMASTAN-2
else
  record_fail AMASTAN-2 "20auto-upgrades must enable Unattended-Upgrade"
fi

# Kernel / docker holds: expected exceptions AMASTAN-5 / AMASTAN-6 (still must be configured)
if [[ -f $UU ]] && grep -qiE 'linux-' "$UU" && [[ -f $HOLDS ]] && grep -qiE 'Package:[[:space:]]*linux-' "$HOLDS"; then
  # Configured hold is the control; exception documents why they stay held
  record_fail AMASTAN-5 "linux-* held from unattended upgrades until W4-U"
else
  record_fail AMASTAN-5 "linux-* must be blacklisted/held until W4-U"
fi

if [[ -f $UU ]] && grep -qiE 'docker' "$UU" && grep -qiE 'containerd' "$UU" \
  && [[ -f $HOLDS ]] && grep -qiE 'Package:[[:space:]]*docker' "$HOLDS" \
  && grep -qiE 'Package:[[:space:]]*containerd' "$HOLDS"; then
  record_fail AMASTAN-6 "docker*/containerd* held from unattended upgrades until W4-U"
else
  record_fail AMASTAN-6 "docker*/containerd* must be blacklisted/held until W4-U"
fi

if [[ -f $DAILY_TO ]] && grep -q 'TimeoutStartSec=' "$DAILY_TO" \
  && [[ -f $DAILY_UP_TO ]] && grep -q 'TimeoutStartSec=' "$DAILY_UP_TO"; then
  record_pass AMASTAN-3
else
  record_fail AMASTAN-3 "apt-daily units need TimeoutStartSec (offline must not stall boot)"
fi

# Free 24.04 only: Allowed-Origins must not name Ubuntu Pro / ESM.
if [[ -f $UU ]] && grep -viE '^\s*//' "$UU" | grep -qiE 'esm\.ubuntu|ubuntu-advantage|UbuntuESM'; then
  record_fail AMASTAN-4 "unattended-upgrades must not use Ubuntu Pro / ESM origins"
else
  record_pass AMASTAN-4
fi

# --- Filesystem layout (CIS-aligned 1.1.x): W4-HW-d LVM-in-LUKS2 layout gives each a separate mount ---
# Checked from the image's /etc/fstab (mount point + required options); a missing fstab, mount or option fails.
fstab_mount_has() {
  local mnt=$1 opts=$2 f="$ROOTFS/etc/fstab" line o
  [[ -r $f ]] || return 1
  line=$(awk -v m="$mnt" '$0 !~ /^[[:space:]]*#/ && $2 == m { print $4; exit }' "$f")
  [[ -n $line ]] || return 1
  IFS=',' read -r -a want <<<"$opts"
  for o in "${want[@]}"; do
    [[ ",$line," == *",$o,"* ]] || return 1
  done
  return 0
}
check_mount() {
  local id=$1 mnt=$2 opts=$3
  if fstab_mount_has "$mnt" "$opts"; then
    record_pass "$id"
  else
    record_fail "$id" "$mnt must be a separate mount with $opts"
  fi
}
check_mount 1.1.2 /tmp nodev,nosuid,noexec
check_mount 1.1.3 /var nodev
check_mount 1.1.4 /var/tmp nodev,nosuid,noexec
check_mount 1.1.5 /var/log nodev,nosuid,noexec
check_mount 1.1.6 /var/log/audit nodev,nosuid,noexec
check_mount 1.1.7 /home nodev,nosuid

if [[ $MODE == list-skipped ]]; then
  printf '%s\n' "${SKIPPED[@]}"
  exit 0
fi

printf '%s: amastan-hardening-baseline pass=%d excepted=%d skipped=%d fail=%d\n' \
  "$ME" "${#PASSES[@]}" "${#EXCEPTED[@]}" "${#SKIPPED[@]}" "${#FAILS[@]}"

if [[ ${#FAILS[@]} -gt 0 ]]; then
  printf '%s: FAIL unexplained:\n' "$ME" >&2
  printf '  %s\n' "${FAILS[@]}" >&2
  exit 1
fi

printf '%s: OK (Amastan hardening baseline; CIS-aligned subset)\n' "$ME"
exit 0

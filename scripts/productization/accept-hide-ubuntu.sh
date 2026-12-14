#!/usr/bin/env bash
# Phase F acceptance — disposable customer VM (NOT the lab). Exit non-zero on any FAIL.
# File-based checks support --root for offline QA (no systemctl/sshd -T).
set -euo pipefail

FAKE_ROOT=""
FAILURES=0

usage() {
  cat <<'EOF'
Usage: accept-hide-ubuntu.sh [--root DIR]

Run after install-host-branding.sh on a disposable Ubuntu 24.04 VM.
With --root, only checks files under DIR (for CI/fixtures).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) shift; [[ $# -ge 1 ]] || { echo "FAIL: --root needs a path" >&2; exit 1; }; FAKE_ROOT=$1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "FAIL: unknown option $1" >&2; exit 1 ;;
  esac
  shift
done

prefix() {
  if [[ -n $FAKE_ROOT ]]; then
    printf '%s/%s' "$FAKE_ROOT" "${1#/}"
  else
    printf '%s' "$1"
  fi
}

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; FAILURES=$((FAILURES + 1)); }

if [[ -z $FAKE_ROOT && -f /etc/amastan/lab-appliance ]]; then
  fail "lab-appliance marker present — run on a disposable VM only"
  printf 'hide-ubuntu acceptance: %s failure(s)\n' "$FAILURES" >&2
  exit 1
fi

# 1) GRUB hidden timeout (merged into /etc/default/grub by installer)
grub=$(prefix /etc/default/grub)
if [[ -f $grub ]]; then
  grep -q '^GRUB_TIMEOUT=0' "$(prefix /etc/default/grub.d/99-amastan.cfg)" 2>/dev/null \
    || grep -q '^GRUB_TIMEOUT=0' "$grub" \
    || fail "GRUB_TIMEOUT not 0"
  grep -q 'GRUB_TIMEOUT_STYLE=hidden' "$(prefix /etc/default/grub.d/99-amastan.cfg)" 2>/dev/null \
    || grep -q 'GRUB_TIMEOUT_STYLE=hidden' "$grub" \
    || fail "GRUB not hidden"
  pass "GRUB timeout hidden"
else
  fail "missing $(prefix /etc/default/grub)"
fi

# 2) Plymouth theme
[[ -d $(prefix /usr/share/plymouth/themes/amastan) ]] \
  && [[ -f $(prefix /usr/share/plymouth/themes/amastan/amastan.plymouth) ]] \
  && pass "Plymouth theme amastan" \
  || fail "Plymouth theme amastan missing"

# 3) tty1 runs amastan-tty1
conf=$(prefix /etc/systemd/system/getty@tty1.service.d/amastan.conf)
if [[ -f $conf ]]; then
  grep -q 'amastan-tty1' "$conf" || fail "tty1 does not launch amastan-tty1"
  pass "tty1 getty drop-in"
else
  fail "missing $conf"
fi

[[ -x $(prefix /usr/local/bin/amastan-tty1) ]] && pass "amastan-tty1 installed" \
  || fail "amastan-tty1 missing or not executable"

# 4) No extra gettys (live VM only)
if [[ -z $FAKE_ROOT ]]; then
  for t in 2 3 4 5 6; do
  if systemctl is-enabled "getty@tty${t}.service" &>/dev/null; then
    fail "tty${t} getty should be masked/disabled"
  fi
  done
  pass "extra getties masked/disabled"
else
  for t in 2 3 4 5 6; do
    drop=$(prefix "/etc/systemd/system/getty@tty${t}.service.d/amastan-branding.conf")
    [[ -f $drop ]] && pass "tty${t} mask drop-in" || fail "tty${t} mask drop-in missing"
  done
fi

# 5) logind — no auto VTs
logind=$(prefix /etc/systemd/logind.conf.d/amastan.conf)
if [[ -f $logind ]]; then
  grep -q '^NAutoVTs=0' "$logind" || fail "logind NAutoVTs"
  pass "logind NAutoVTs=0"
else
  fail "missing $logind"
fi

# 6) Motd / issue sanitized
if [[ -f $(prefix /etc/motd) ]] && grep -qi ubuntu "$(prefix /etc/motd)" 2>/dev/null; then
  fail "/etc/motd mentions Ubuntu"
else
  pass "/etc/motd clean"
fi
if [[ -s $(prefix /etc/issue) ]]; then
  fail "/etc/issue should be empty for customer"
else
  pass "/etc/issue empty"
fi

# 7) sshd banners
banner_conf=$(prefix /etc/ssh/sshd_config.d/00-amastan-banners.conf)
[[ -f $banner_conf ]] && pass "sshd banner drop-in" || fail "sshd banner drop-in missing"
if [[ -z $FAKE_ROOT ]]; then
  if sshd -T 2>/dev/null | grep -qi '^printmotd no'; then
    pass "sshd PrintMotd no"
  else
    fail "sshd PrintMotd not no"
  fi
fi

gate=$(prefix /usr/local/bin/amastan-ssh-gate)
[[ -x $gate ]] && pass "amastan-ssh-gate installed" || fail "amastan-ssh-gate missing"

# 8) Lab engineering user must not exist on customer image
if [[ -z $FAKE_ROOT ]]; then
  id swg &>/dev/null && fail "engineering user swg must not exist on customer image" \
    || pass "no swg user"
fi

# 9) Product tree lab IPs
if [[ -d $(prefix /opt/amastan) ]]; then
  if grep -r '192.168.122.7[89]' "$(prefix /opt/amastan)" 2>/dev/null; then
    fail "lab IPs found under /opt/amastan"
  else
    pass "no lab IPs under /opt/amastan"
  fi
fi

if [[ $FAILURES -eq 0 ]]; then
  pass "hide-ubuntu acceptance passed"
  exit 0
fi
printf 'hide-ubuntu acceptance: %s failure(s)\n' "$FAILURES" >&2
exit 1
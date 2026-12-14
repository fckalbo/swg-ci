#!/usr/bin/env bash
# 99-sanitize must purge build journals BEFORE the secret scan (the scanner rejects any
# persistent journal) and must not restart journald onto /var/log/journal afterwards.
# It must also mask the serial getty on the shipped image.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
S="$REPO_ROOT/packaging/image/scripts/99-sanitize.sh"
die() { printf 'test_sanitize_journal_order: %s\n' "$*" >&2; exit 1; }
purge=$(grep -n 'find /var/log/journal -mindepth 1 -delete' "$S" | head -1 | cut -d: -f1)
scan=$(grep -n 'SCAN_LIVE_BUILD_USER=packer bash -c' "$S" | head -1 | cut -d: -f1)
[[ -n $purge && -n $scan ]] || die "purge or scan line not found"
(( purge < scan )) || die "journal purge (line $purge) must come before the scan (line $scan)"
grep -q 'journalctl --relinquish-var' "$S" || die "journald must move to volatile storage before the purge"
! grep -qE 'systemctl (re)?start systemd-journald' "$S" || die "journald must not be restarted onto /var/log/journal"
grep -q 'serial-getty@ttyS0.service' "$S" || die "serial getty must be masked"
printf 'test_sanitize_journal_order: OK\n'

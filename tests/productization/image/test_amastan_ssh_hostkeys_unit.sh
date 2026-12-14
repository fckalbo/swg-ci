#!/usr/bin/env bash
# Ordering constraints for amastan-ssh-hostkeys.service (first-boot ssh-keygen -A).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
UNIT="$REPO_ROOT/packaging/image/files/amastan-ssh-hostkeys.service"
die() { printf 'test_amastan_ssh_hostkeys_unit: %s\n' "$*" >&2; exit 1; }

[[ -f $UNIT ]] || die "missing unit file: $UNIT"

grep -q '^After=.*systemd-remount-fs\.service' "$UNIT" || die "After= must include systemd-remount-fs.service"
grep -q '^After=.*local-fs\.target' "$UNIT" || die "After= must include local-fs.target"
grep -q '^RequiresMountsFor=/etc/ssh' "$UNIT" || die "RequiresMountsFor=/etc/ssh required when DefaultDependencies=no"
grep -q '^Before=ssh\.service ssh\.socket' "$UNIT" || die "Before=ssh.service ssh.socket required"

grep -q '^ExecStart=/usr/bin/ssh-keygen -A$' "$UNIT" || die "ExecStart must be /usr/bin/ssh-keygen (Ubuntu path; /usr/sbin gives 203/EXEC)"
printf 'OK: amastan-ssh-hostkeys unit ordering\n'
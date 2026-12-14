#!/usr/bin/env bash
# Provisioners must not delete the Packer SSH user; shutdown_command must remove it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PKR="$REPO_ROOT/packaging/image/packer.pkr.hcl"
SCRIPTS="$REPO_ROOT/packaging/image/scripts"

die() { printf 'test_packer_build_user_sanitize: %s\n' "$*" >&2; exit 1; }

ssh_user=$(grep -E '^\s*ssh_username\s*=' "$PKR" | sed -n 's/.*"\([^"]*\)".*/\1/p')
[[ -n $ssh_user ]] || die "could not read ssh_username from packer.pkr.hcl"

shutdown_line=$(grep -E '^\s*shutdown_command\s*=' "$PKR" || true)
[[ -n $shutdown_line ]] || die "missing shutdown_command in packer.pkr.hcl"
echo "$shutdown_line" | grep -qF "userdel" || die "shutdown_command must remove build user via userdel"
echo "$shutdown_line" | grep -qF "/home/${ssh_user}" || die "shutdown_command must remove /home/${ssh_user}"
echo "$shutdown_line" | grep -qF "shutdown -P now" || die "shutdown_command must power off after userdel"

for s in "$SCRIPTS"/*.sh; do
  base=$(basename "$s")
  [[ $base == lib-provision.sh ]] && continue
  if grep -vE '^\s*#' "$s" | grep -qE '\buserdel\b.*\b'"$ssh_user"'\b'; then
    die "$base must not userdel $ssh_user (runs in that SSH session)"
  fi
  if grep -vE '^\s*#' "$s" | grep -qE 'rm -rf[[:space:]]+/home/'"$ssh_user"'\b'; then
    die "$base must not rm -rf /home/$ssh_user (use shutdown_command)"
  fi
done

grep -q 'shutdown_command.*packer' "$PKR" || die "expected shutdown_command to target packer build user"
grep -q 'cannot userdel while SSH session is packer' "$SCRIPTS/99-sanitize.sh" || \
  die "99-sanitize.sh must document deferred packer user removal"

printf 'test_packer_build_user_sanitize: OK\n'
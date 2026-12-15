#!/usr/bin/env bash
# Every packaging/image provisioner script must source /tmp/lib-provision.sh (uploaded via file provisioner).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PKR="$REPO_ROOT/packaging/image/packer.pkr.hcl"
SCRIPTS="$REPO_ROOT/packaging/image/scripts"

die() { printf 'test_packer_provision_uploads: %s\n' "$*" >&2; exit 1; }

grep -q 'destination = "/tmp/lib-provision.sh"' "$PKR" || \
  die "packer.pkr.hcl missing file provisioner for lib-provision.sh"

if ! grep -A200 'provisioner "shell"' "$PKR" | grep -q '{{ .Vars }}'; then
  die 'shell provisioner execute_command must pass Packer environment_vars via env {{ .Vars }}'
fi
if grep 'execute_command' "$PKR" | grep -q 'sudo -S -E bash'; then
  die 'shell execute_command must use "sudo -S env {{ .Vars }} bash", not sudo -E (env_reset drops vars)'
fi

bash "$REPO_ROOT/tests/productization/image/test_packer_guest_env_paths.sh" || die "guest env path test failed"

for s in "$SCRIPTS"/*.sh; do
  base=$(basename "$s")
  [[ $base == lib-provision.sh ]] && continue
  # Host/fixture checkers invoked by 04-harden-os.sh / build-qcow2.sh — not Packer provisioners.
  [[ $base == check-*.sh ]] && continue
  grep -q 'source /tmp/lib-provision.sh' "$s" || die "$base must source /tmp/lib-provision.sh"
done

printf 'test_packer_provision_uploads: OK\n'
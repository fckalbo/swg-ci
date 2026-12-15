#!/usr/bin/env bash
# Guest provisioners must not receive build-host paths (repo root, $HOME, packer vars).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PKR="$REPO_ROOT/packaging/image/packer.pkr.hcl"

die() { printf 'test_packer_guest_env_paths: %s\n' "$*" >&2; exit 1; }

mapfile -t env_lines < <(grep -E '^\s+"[A-Z]' "$PKR" || true)
[[ ${#env_lines[@]} -gt 0 ]] || die "no environment_vars lines in packer.pkr.hcl"

for line in "${env_lines[@]}"; do
  keyval=${line#*\"}
  keyval=${keyval%\",}
  val=${keyval#*=}
  if [[ $line == *IMAGE_*_FILE=* || $line == *"_DIR="* ]]; then
    case "$val" in
      *\$\{var.*\}*) die "guest file/dir env must not reference packer host var: $line" ;;
      *"$REPO_ROOT"*) die "guest file/dir env must not embed repo root: $line" ;;
      /home/*|/Users/*) die "guest file/dir env must not use host home: $line" ;;
      /var/lib/amastan-build/*) ;;
      *) die "IMAGE_* / *_DIR guest paths must be under /var/lib/amastan-build (W4-HW-d: /tmp is noexec): $line" ;;
    esac
  fi
done

grep -q 'IMAGE_COMMUNITY_TOKEN_FILE=/var/lib/amastan-build/amastan-payload/community.token' "$PKR" || \
  die "expected guest IMAGE_COMMUNITY_TOKEN_FILE under /var/lib/amastan-build/amastan-payload"
grep -q 'IMAGE_BREAKGLASS_PUBKEY_FILE=/var/lib/amastan-build/amastan-payload/vendor_breakglass_ed25519.pub' "$PKR" || \
  die "expected guest breakglass path under /var/lib/amastan-build/amastan-payload"
grep -q 'AMASTAN_IMAGE_BUNDLE_DIR=/var/lib/amastan-build/amastan-images' "$PKR" || \
  die "expected guest AMASTAN_IMAGE_BUNDLE_DIR=/var/lib/amastan-build/amastan-images"
grep -q 'amastan_payload_dir' "$PKR" || die "missing amastan_payload_dir variable"
grep -q 'destination = "/var/lib/amastan-build/amastan-payload"' "$PKR" || die "missing payload file provisioner"
grep -q 'destination = "/var/lib/amastan-build/amastan-images"' "$PKR" || die "missing image bundle file provisioner"

printf 'test_packer_guest_env_paths: OK\n'
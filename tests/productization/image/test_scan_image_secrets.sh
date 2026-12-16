#!/usr/bin/env bash
# Fixture tests for scan-image-secrets.sh (one fail case per forbidden item).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCANNER="$REPO_ROOT/scripts/productization/scan-image-secrets.sh"
die() { printf 'test_scan_image_secrets: %s\n' "$*" >&2; exit 1; }

[[ -x $SCANNER ]] || die "scanner not executable"

tmpdir=""
cleanup() { [[ -n $tmpdir ]] && rm -rf "$tmpdir"; }
trap cleanup EXIT

make_clean_tree() {
  tmpdir=$(mktemp -d)
  mkdir -p "$tmpdir/opt/amastan/config/license/keyring" "$tmpdir/etc/amastan" "$tmpdir/etc/ssh"
  printf 'example\n' >"$tmpdir/opt/amastan/.env.example"
  printf 'pub\n' >"$tmpdir/opt/amastan/config/license/keyring/amastan-2026-1.pub"
  touch "$tmpdir/etc/machine-id"
  chmod 0644 "$tmpdir/etc/machine-id"
}

expect_pass() {
  if "$SCANNER" "$tmpdir" >/dev/null; then
  printf 'OK pass: %s\n' "$1"
  else
    die "expected PASS for $1"
  fi
}

expect_fail() {
  local name=$1 needle=$2
  local out
  if out=$("$SCANNER" "$tmpdir" 2>&1); then
    die "expected FAIL for $name"
  fi
  if [[ "$out" != *"$needle"* ]]; then
    printf '%s\n' "$out" >&2
    die "FAIL message mismatch for $name (want substring: $needle)"
  fi
  printf 'OK fail: %s\n' "$name"
}

make_clean_tree
expect_pass "clean tree"

make_clean_tree
mkdir -p "$tmpdir/etc/amastan/release"
cp "$REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub" "$tmpdir/etc/amastan/release/cosign.pub"
expect_pass "release public key under /etc/amastan/release"

make_clean_tree
mkdir -p "$tmpdir/opt/amastan/sidecar/app"
printf 'x = os.getenv("ADMIN_DEV_PASSWORD")\n' >"$tmpdir/opt/amastan/sidecar/app/config.py"
expect_pass "admin dev password name only in source"

make_clean_tree
mkdir -p "$tmpdir/opt/amastan"
printf 'ADMIN_DEV_PASSWORD=hunter2\n' >"$tmpdir/opt/amastan/.env"
expect_fail "admin_dev_password_dotenv" ".env file present"

run_case() {
  local name=$1 needle=$2
  make_clean_tree
  case "$name" in
    lab_ip)
      mkdir -p "$tmpdir/opt/amastan/scripts"
      printf 'SWG_DATA_IP=192.168.122.79\n' >"$tmpdir/opt/amastan/scripts/x.sh"
      ;;
    vendor_pem)
      mkdir -p "$tmpdir/opt/amastan/config/license"
      touch "$tmpdir/opt/amastan/config/license/vendor_ed25519.pem"
      ;;
    dot_env)
      printf 'x=1\n' >"$tmpdir/opt/amastan/.env"
      ;;
    jwt_private)
      mkdir -p "$tmpdir/opt/amastan/config/jwt"
      touch "$tmpdir/opt/amastan/config/jwt/private.pem"
      ;;
    admin_dev_password)
      mkdir -p "$tmpdir/opt/amastan/config"
      printf 'ADMIN_DEV_PASSWORD=secret\n' >"$tmpdir/opt/amastan/config/foo.yaml"
      ;;
    swg_user)
      printf 'swg:x:1000:1000::/home/swg:/bin/bash\n' >>"$tmpdir/etc/passwd"
      ;;
    lab_marker)
      touch "$tmpdir/etc/amastan/lab-appliance"
      ;;
    bash_history)
      mkdir -p "$tmpdir/root"
      printf 'ls\n' >"$tmpdir/root/.bash_history"
      ;;
    ssh_host_key)
      touch "$tmpdir/etc/ssh/ssh_host_ed25519_key"
      ;;
    machine_id)
      printf 'abc\n' >"$tmpdir/etc/machine-id"
      ;;
    cloud_init)
      mkdir -p "$tmpdir/var/lib/cloud/instances/iid"
      touch "$tmpdir/var/lib/cloud/instances/iid/sem"
      ;;
    authorized_keys)
      mkdir -p "$tmpdir/root/.ssh"
      touch "$tmpdir/root/.ssh/authorized_keys"
      ;;
    release_private_key)
      mkdir -p "$tmpdir/etc/amastan/release"
      printf -- '-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\nx\n-----END ENCRYPTED SIGSTORE PRIVATE KEY-----\n' \
        >"$tmpdir/etc/amastan/release/cosign.key"
      ;;
    breakglass_pem)
      mkdir -p "$tmpdir/etc/amastan/breakglass"
      touch "$tmpdir/etc/amastan/breakglass/vendor_breakglass_ed25519.pem"
      ;;
    bad_crypttab)
      printf 'dm_crypt UUID=xxx none luks\n' >"$tmpdir/etc/crypttab"
      ;;
    ssh_unmasked)
      mkdir -p "$tmpdir/etc/systemd/system"
      printf 'ssh_policy=breakglass\n' >"$tmpdir/etc/amastan/image-policy"
      ln -s /lib/systemd/system/ssh.service "$tmpdir/etc/systemd/system/ssh.service"
      ;;
    luks_key_mode)
      mkdir -p "$tmpdir/etc/amastan"
      printf 'secret\n' >"$tmpdir/etc/amastan/bootstrap-luks.key"
      chmod 0644 "$tmpdir/etc/amastan/bootstrap-luks.key"
      ;;
    packer_user)
      printf 'packer:x:1001:1001::/home/packer:/bin/bash\n' >>"$tmpdir/etc/passwd"
      ;;
    packer_sudoers)
      mkdir -p "$tmpdir/etc/sudoers.d"
      printf 'packer ALL=(ALL) NOPASSWD:ALL\n' >"$tmpdir/etc/sudoers.d/packer-build"
      ;;
    image_build_marker)
      mkdir -p "$tmpdir/etc/amastan"
      printf 'build\n' >"$tmpdir/etc/amastan/image-build-in-progress"
      ;;
    disposable_vm_marker)
      mkdir -p "$tmpdir/etc/amastan"
      touch "$tmpdir/etc/amastan/disposable-vm-test"
      ;;
    vendor_pub_root)
      mkdir -p "$tmpdir/opt/amastan/config/license"
      touch "$tmpdir/opt/amastan/config/license/vendor_ed25519.pub"
      ;;
    journal_user)
      mkdir -p "$tmpdir/var/log/journal/abc123"
      touch "$tmpdir/var/log/journal/abc123/user-1000.journal"
      ;;
    journal_system)
      mkdir -p "$tmpdir/var/log/journal/def456"
      touch "$tmpdir/var/log/journal/def456/system.journal"
      ;;
    *) die "unknown case $name" ;;
  esac
  expect_fail "$name" "$needle"
}

run_case lab_ip "192.168.122"
run_case vendor_pem "vendor private key"
run_case dot_env ".env file present"
run_case jwt_private "JWT private key"
run_case admin_dev_password "ADMIN_DEV_PASSWORD assignment"
run_case swg_user "user swg"
run_case lab_marker "lab-appliance"
run_case bash_history "shell history"
run_case ssh_host_key "SSH host key"
run_case machine_id "machine-id"
run_case cloud_init "cloud-init"
run_case authorized_keys "authorized_keys"
run_case breakglass_pem "private key"
run_case release_private_key "private key under /etc/amastan/release"
run_case bad_crypttab "crypttab"
run_case ssh_unmasked "not masked for breakglass"
run_case luks_key_mode "mode 0600"
run_case packer_user "packer build user"
run_case packer_sudoers "packer sudoers"
run_case image_build_marker "host test/build marker"
run_case disposable_vm_marker "host test/build marker"
run_case vendor_pub_root "vendor_ed25519.pub must not ship"
run_case journal_user "persistent journal file"
run_case journal_system "persistent journal file"

printf 'test_scan_image_secrets: all cases passed\n'
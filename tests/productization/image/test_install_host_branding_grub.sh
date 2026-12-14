#!/usr/bin/env bash
# W1-D (F-074): the boot-menu password lives in a GRUB script (/etc/grub.d/01_amastan_users,
# 0700), never in /etc/default/grub.d (sourced as shell by grub-mkconfig); the normal Ubuntu
# entries are --unrestricted so boot stays unattended; update-grub errors are not swallowed;
# the image build passes the hash (release builds refuse to go without one) and Packer
# listens on loopback only.
#
# install-host-branding.sh --root needs a root-owned /etc/amastan/disposable-vm-test. Without
# root, the test re-runs itself in a user+mount namespace over an overlay of /etc, so the host
# /etc is never written.
#
# Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- bash tests/productization/image/test_install_host_branding_grub.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
INSTALL="$ROOT/scripts/productization/install-host-branding.sh"
SELF="$ROOT/tests/productization/image/test_install_host_branding_grub.sh"

if [[ ${AMASTAN_GRUB_TEST_INNER:-0} != 1 && ! -f /etc/amastan/disposable-vm-test ]]; then
  if [[ ${EUID:-0} -eq 0 ]]; then
    echo "FAIL: run as a normal user (the test makes its own namespace) or install /etc/amastan/disposable-vm-test"; exit 1
  fi
  unshare -rm true 2>/dev/null || { echo "FAIL: unshare -rm unavailable: cannot stage the disposable marker"; exit 1; }
  ov="$(mktemp -d "${TMPDIR:-/tmp}/grubtest-ov.XXXXXX")"
  mkdir -p "$ov/u" "$ov/w"
  rc=0
  unshare -rm bash -c '
    set -euo pipefail
    mount -t overlay overlay -o "lowerdir=/etc,upperdir=$1/u,workdir=$1/w" /etc
    mkdir -p /etc/amastan
    install -m 0644 /dev/null /etc/amastan/disposable-vm-test
    AMASTAN_GRUB_TEST_INNER=1 exec bash "$2"' _ "$ov" "$SELF" || rc=$?
  chmod -R u+rwX "$ov" 2>/dev/null || true
  rm -rf "$ov"
  exit "$rc"
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/grubtest.XXXXXX")"
trap 'rm -rf "$work"' EXIT
fail=0
pass() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }

# A well-formed PBKDF2 hash for a throwaway fixture password (not a credential).
HASH=$(python3 -c '
import hashlib
salt = bytes(range(64))
dk = hashlib.pbkdf2_hmac("sha512", b"fixture-not-a-secret", salt, 10000, 64)
print("grub.pbkdf2.sha512.10000.%s.%s" % (salt.hex().upper(), dk.hex().upper()))')
printf 'password_pbkdf2 amastan %s\n' "$HASH" >"$work/hash.line"
printf 'PBKDF2 hash of your password is %s\n' "$HASH" >"$work/hash.mkpasswd"
printf 'no hash in here\n' >"$work/hash.none"
ALT=${HASH%?}; [[ ${HASH: -1} == A ]] && ALT+=B || ALT+=A
printf 'password_pbkdf2 amastan %s\npassword_pbkdf2 amastan %s\n' "$HASH" "$ALT" >"$work/hash.two"

CLASS_LINE='CLASS="--class gnu-linux --class gnu --class os"'
seed_root() { # dir [with-10_linux 0|1]
  local r=$1
  mkdir -p "$r/etc/default/grub.d" "$r/etc/grub.d" "$r/etc/update-motd.d"
  printf 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n' >"$r/etc/default/grub"
  if [[ ${2:-1} -eq 1 ]]; then
    # The lines of Ubuntu 24.04 /etc/grub.d/10_linux that matter here (grub2-common).
    cat >"$r/etc/grub.d/10_linux" <<EOF
#! /bin/sh
set -e
$CLASS_LINE
if [ "x\${GRUB_DISTRIBUTOR}" = "x" ] ; then
  OS=GNU/Linux
else
  CLASS="--class \$(echo \${GRUB_DISTRIBUTOR} | tr 'A-Z' 'a-z' | cut -d' ' -f1|LC_ALL=C sed 's,[^[:alnum:]_],_,g') \${CLASS}"
fi
echo "menuentry 'Ubuntu' \${CLASS} \\\$menuentry_id_option 'gnulinux-simple-x' {"
EOF
    chmod 0755 "$r/etc/grub.d/10_linux"
  fi
}
tree_hash() { (cd "$1" && find . -type f -exec sha256sum {} + | sort -k2); }
run_install() { bash "$INSTALL" --root "$@"; }

# 1. --dry-run with a hash: plans the GRUB users script and --unrestricted, writes nothing.
R="$work/dry"; seed_root "$R"; before=$(tree_hash "$R")
if out=$(run_install "$R" --dry-run --grub-pbkdf2-file "$work/hash.line" 2>&1); then
  grep -q 'would write /etc/grub.d/01_amastan_users' <<<"$out" && pass "dry-run plans /etc/grub.d/01_amastan_users" || bad "dry-run does not plan /etc/grub.d/01_amastan_users"
  grep -q -- '--unrestricted' <<<"$out" && pass "dry-run plans the --unrestricted change" || bad "dry-run does not plan --unrestricted"
  [[ $(tree_hash "$R") == "$before" ]] && pass "dry-run writes nothing" || bad "dry-run changed the tree"
else
  bad "dry-run with a hash exited non-zero: $(tail -1 <<<"$out")"
fi

# 2. Install with a hash.
R="$work/real"; seed_root "$R"
cp "$R/etc/grub.d/10_linux" "$work/10_linux.orig"
if out=$(run_install "$R" --grub-pbkdf2-file "$work/hash.line" 2>&1); then pass "install with a hash"; else bad "install with a hash exited non-zero: $(tail -1 <<<"$out")"; fi
U="$R/etc/grub.d/01_amastan_users"
if [[ -f $U ]]; then
  [[ $(stat -c %a "$U") == 700 ]] && pass "01_amastan_users is mode 0700" || bad "01_amastan_users mode $(stat -c %a "$U")"
  gen=$(AMASTAN_GRUB_LINUX="$R/etc/grub.d/10_linux" AMASTAN_GRUB_LOGGER=true sh "$U")
  [[ $gen == $'set superusers="amastan"\n'"password_pbkdf2 amastan $HASH" ]] \
    && pass "01_amastan_users emits set superusers and the hash" || bad "01_amastan_users output: $gen"
  if command -v grub-script-check >/dev/null 2>&1; then
    printf '%s\n' "$gen" | grub-script-check && pass "generated GRUB lines pass grub-script-check" || bad "grub-script-check rejects the generated lines"
  else
    echo "NOTE: grub-script-check not installed; GRUB syntax not checked"
  fi
else
  bad "no /etc/grub.d/01_amastan_users written"
fi
if grep -rqE 'password_pbkdf2|grub\.pbkdf2|GRUB_SUPERUSER|superusers' "$R/etc/default" 2>/dev/null; then
  bad "hash-like or superuser lines under /etc/default (grub-mkconfig sources it as shell): $(grep -rlE 'password_pbkdf2|grub\.pbkdf2|GRUB_SUPERUSER|superusers' "$R/etc/default")"
else
  pass "nothing hash-like under /etc/default/grub.d"
fi
bash -c 'set -euo pipefail; . "$1"' _ "$R/etc/default/grub.d/99-amastan.cfg" \
  && pass "99-amastan.cfg sources cleanly as shell" || bad "99-amastan.cfg does not source as shell"
n=$(grep -c -- '--unrestricted' "$R/etc/grub.d/10_linux" || true)
grep -qxF 'CLASS="--class gnu-linux --class gnu --class os --unrestricted"' "$R/etc/grub.d/10_linux" && [[ $n -eq 1 ]] \
  && pass "10_linux normal entries marked --unrestricted (once)" || bad "10_linux CLASS not marked --unrestricted exactly once ($n)"
entry=$(GRUB_DISTRIBUTOR=Ubuntu sh "$R/etc/grub.d/10_linux")
grep -q -- "--unrestricted" <<<"$entry" && pass "the generated Ubuntu menuentry carries --unrestricted" || bad "generated menuentry: $entry"

# 2b. W1-D re-review NR-1: a grub update that regenerates 10_linux without --unrestricted must not
# make every boot stop at the password prompt (under design B nobody holds it). The users script
# sets the superuser only while the normal entries are unrestricted; otherwise none (the menu is
# editable, the lesser harm) and a warning on stderr (update-grub / apt output) and the journal.
if [[ -f $U ]]; then
  ok_out=$(AMASTAN_GRUB_LINUX="$R/etc/grub.d/10_linux" sh "$U" 2>"$work/err")
  grep -qx 'set superusers="amastan"' <<<"$ok_out" && pass "lock active while 10_linux is --unrestricted" || bad "lock not active: $ok_out"
  cp "$work/10_linux.orig" "$work/10_linux.regenerated"   # the package's version, no --unrestricted
  lost=$(AMASTAN_GRUB_LINUX="$work/10_linux.regenerated" AMASTAN_GRUB_LOGGER=true sh "$U" 2>"$work/err")
  grep -q 'superusers' <<<"$lost" && bad "regenerated 10_linux: the superuser is still set (every boot would stop at the prompt)" \
    || pass "regenerated 10_linux: no superuser set, the default entry still boots unattended"
  grep -q 'password_pbkdf2' <<<"$lost" && bad "regenerated 10_linux: hash still emitted" || pass "regenerated 10_linux: no hash emitted"
  grep -q 'WARNING.*boot-menu lock' "$work/err" && pass "regenerated 10_linux: warning on stderr names the suspended lock" || bad "no warning: $(cat "$work/err")"
  if command -v grub-script-check >/dev/null 2>&1; then
    # grub-script-check exits 1 on command-free input ("contains no commands"); grub-mkconfig
    # checks the assembled grub.cfg, so check the fragment followed by a command as it lands there.
    printf '%s\ntrue\n' "$lost" | grub-script-check && pass "suspended-lock output is valid GRUB script" || bad "suspended-lock output fails grub-script-check"
  fi
  grep -q 'logger' "$U" && pass "the suspended lock is also logged to the journal (logger)" || bad "no journal line for a suspended lock"
fi

# 3. Idempotent.
snap=$(tree_hash "$R")
run_install "$R" --grub-pbkdf2-file "$work/hash.line" >/dev/null 2>&1 || bad "second install exited non-zero"
[[ $(tree_hash "$R" | grep -v host-branding-backup) == "$(grep -v host-branding-backup <<<"$snap")" ]] \
  && pass "second install changes nothing" || bad "second install changed the tree"

# 4. Hash formats accepted, bad inputs refused (exit non-zero, nothing half-written).
R2="$work/mkpasswd"; seed_root "$R2"
run_install "$R2" --grub-pbkdf2-file "$work/hash.mkpasswd" >/dev/null 2>&1 \
  && grep -qF "password_pbkdf2 amastan $HASH" <(AMASTAN_GRUB_LINUX="$R2/etc/grub.d/10_linux" AMASTAN_GRUB_LOGGER=true sh "$R2/etc/grub.d/01_amastan_users") \
  && pass "grub-mkpasswd-pbkdf2 output accepted" || bad "grub-mkpasswd-pbkdf2 output not accepted"
refuse() { local what=$1; shift; local r="$work/refuse-$RANDOM"; seed_root "$r" "${SEED:-1}"
  if run_install "$r" "$@" >/dev/null 2>"$work/err"; then bad "$what: exited 0"
  else [[ ! -e $r/etc/grub.d/01_amastan_users ]] && pass "$what (exit non-zero: $(tail -1 "$work/err"))" || bad "$what: users script written anyway"; fi; }
refuse "missing hash file refused" --grub-pbkdf2-file "$work/does-not-exist"
refuse "missing hash file refused in --dry-run" --dry-run --grub-pbkdf2-file "$work/does-not-exist"
refuse "file without a PBKDF2 hash refused" --grub-pbkdf2-file "$work/hash.none"
refuse "file with two different hashes refused" --grub-pbkdf2-file "$work/hash.two"
SEED=0 refuse "no 10_linux to mark --unrestricted: refused (every boot would ask for a password)" --grub-pbkdf2-file "$work/hash.line"

# 5. update-grub errors are reported when a hash was given.
R3="$work/ug"; seed_root "$R3"
if AMASTAN_UPDATE_GRUB_CMD=false run_install "$R3" --grub-pbkdf2-file "$work/hash.line" >/dev/null 2>"$work/err"; then
  bad "a failing update-grub was swallowed"
else
  grep -q 'update-grub failed' "$work/err" && pass "a failing update-grub fails the install" || bad "update-grub failure message: $(tail -1 "$work/err")"
fi
R4="$work/ug-ok"; seed_root "$R4"
AMASTAN_UPDATE_GRUB_CMD=true run_install "$R4" --grub-pbkdf2-file "$work/hash.line" >/dev/null 2>&1 \
  && pass "a succeeding update-grub passes" || bad "install with a succeeding update-grub failed"

# 6. No hash: no users script, 10_linux untouched (development images).
R5="$work/nohash"; seed_root "$R5"
run_install "$R5" >/dev/null 2>&1 || bad "install without a hash exited non-zero"
[[ ! -e $R5/etc/grub.d/01_amastan_users ]] && cmp -s "$R5/etc/grub.d/10_linux" "$work/10_linux.orig" \
  && pass "without a hash: no boot-menu password, 10_linux untouched" || bad "without a hash the GRUB files changed"

# 6b. W1-D review P3-2: 10_linux is a grub-common conffile. If an update takes the maintainer's
# version, --unrestricted is gone while superusers stays and every boot would wait for a password.
# An apt hook runs --check-grub-lock after every dpkg run and puts --unrestricted back.
HOOK="$R/etc/apt/apt.conf.d/99-amastan-grub-lock"
if [[ -f $HOOK ]] && grep -qF 'install-host-branding.sh --check-grub-lock' "$HOOK" && grep -q '^DPkg::Post-Invoke' "$HOOK"; then
  pass "apt DPkg::Post-Invoke hook installed with the boot-menu lock"
else
  bad "no apt hook re-checking the GRUB lock after package updates ($HOOK)"
fi
[[ ! -e $R5/etc/apt/apt.conf.d/99-amastan-grub-lock ]] && pass "no apt hook without a lock" || bad "apt hook installed without a lock"
cp "$work/10_linux.orig" "$R/etc/grub.d/10_linux"           # the maintainer's version came in
if AMASTAN_UPDATE_GRUB_CMD=true run_install "$R" --check-grub-lock >"$work/out" 2>&1; then
  grep -qxF 'CLASS="--class gnu-linux --class gnu --class os --unrestricted"' "$R/etc/grub.d/10_linux" \
    && pass "--check-grub-lock puts --unrestricted back on a replaced 10_linux" || bad "--check-grub-lock did not repair 10_linux"
else
  bad "--check-grub-lock exited non-zero: $(tail -1 "$work/out")"
fi
before=$(tree_hash "$R")
AMASTAN_UPDATE_GRUB_CMD=false run_install "$R" --check-grub-lock >/dev/null 2>&1 \
  && [[ $(tree_hash "$R") == "$before" ]] && pass "--check-grub-lock with a consistent lock changes nothing (no update-grub)" || bad "--check-grub-lock not a no-op on a consistent lock"
run_install "$R5" --check-grub-lock >/dev/null 2>&1 && cmp -s "$R5/etc/grub.d/10_linux" "$work/10_linux.orig" \
  && pass "--check-grub-lock without a lock leaves 10_linux alone" || bad "--check-grub-lock touched an unlocked image"

# 7. Uninstall restores 10_linux and removes the users script.
run_install "$R" --uninstall >/dev/null 2>&1 || bad "uninstall exited non-zero"
[[ ! -e $R/etc/grub.d/01_amastan_users ]] && cmp -s "$R/etc/grub.d/10_linux" "$work/10_linux.orig" && [[ ! -e $HOOK ]] \
  && pass "uninstall removes 01_amastan_users and the apt hook, restores 10_linux" || bad "uninstall left GRUB changes"

# 8. The image build passes the hash; a release build refuses to go without one.
BUILD="$ROOT/scripts/productization/image/build-qcow2.sh"
fnsrc=$(sed -n '/^stage_grub_pbkdf2() {$/,/^}$/p' "$BUILD")
if [[ -z $fnsrc ]]; then
  bad "build-qcow2.sh has no stage_grub_pbkdf2()"
else
  stage() { # DEV FILE [PROOF] -> stages into $work/payload
    rm -rf "$work/payload"; mkdir -p "$work/payload"
    bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { echo \"\$*\"; }
      DEV_BUILD=$1 PRINT_ONLY=0 GRUB_PBKDF2_FILE='$2' PROOF_BUILD=${3:-0}
      $fnsrc
      stage_grub_pbkdf2 '$work/payload'"
  }
  # CTO ruling Q4: without a given hash a release image ships a random hash nobody holds.
  fnsrc="$(sed -n '/^random_grub_pbkdf2() {$/,/^}$/p' "$BUILD")
$fnsrc"
  if stage 0 "" >/dev/null 2>&1 && grep -qE '^password_pbkdf2 amastan grub\.pbkdf2\.sha512\.2000000\.[0-9A-F]{128}\.[0-9A-F]{128}$' "$work/payload/grub-pbkdf2"; then
    first=$(cat "$work/payload/grub-pbkdf2")
    stage 0 "" >/dev/null 2>&1
    [[ $(cat "$work/payload/grub-pbkdf2") != "$first" ]] && [[ $(stat -c %a "$work/payload/grub-pbkdf2") == 600 ]] \
      && pass "release build without --grub-pbkdf2-file stages a fresh random hash (Q4)" || bad "random hash not fresh per build or not 0600"
  else
    bad "release build without --grub-pbkdf2-file did not stage a random hash (Q4)"
  fi
  out=$(stage 1 "" 2>&1) && grep -q WARNING <<<"$out" && [[ ! -e $work/payload/grub-pbkdf2 ]] \
    && pass "dev build may skip the hash, with a warning" || bad "dev build without hash: $out"
  # W1-D re-review NR-2: a supplied hash stays for the life of the box (design B), so it is
  # accepted only for an explicit proof build; a release build always gets the random hash.
  if stage 0 "$work/hash.mkpasswd" >/dev/null 2>"$work/err"; then
    bad "a supplied hash was staged without --proof-build"
  else
    grep -q -- '--proof-build' "$work/err" && pass "a supplied hash without --proof-build is refused (says --proof-build)" || bad "refusal does not name --proof-build: $(cat "$work/err")"
  fi
  stage 0 "$work/hash.mkpasswd" 1 >/dev/null 2>&1 && [[ $(stat -c %a "$work/payload/grub-pbkdf2") == 600 ]] \
    && [[ $(cat "$work/payload/grub-pbkdf2") == "password_pbkdf2 amastan $HASH" ]] \
    && pass "proof build stages the supplied hash (0600, one password_pbkdf2 line)" || bad "hash not staged as expected"
  stage 0 "" 1 >/dev/null 2>&1 && bad "--proof-build without a test hash was accepted" || pass "--proof-build without --grub-pbkdf2-file is refused"
  stage 0 "$work/hash.none" 1 >/dev/null 2>&1 && bad "a file without a hash was staged" || pass "a file without a hash is refused at build"
  prsrc=$(sed -n '/^stage_proof_marker() {$/,/^}$/p' "$BUILD")
  if [[ -z $prsrc ]]; then
    bad "build-qcow2.sh has no stage_proof_marker()"
  else
    prm() { rm -rf "$work/payload"; mkdir -p "$work/payload"
      bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
        PROOF_BUILD=$1
        $prsrc
        stage_proof_marker '$work/payload'"; }
    prm 0 && [[ ! -e $work/payload/proof-build ]] && pass "release build: no proof-build marker" || bad "release build staged a proof marker"
    prm 1 && [[ -s $work/payload/proof-build ]] && pass "proof build stages the proof-build marker" || bad "proof build staged no marker"
  fi
fi
# CTO ruling after fix round 3: design A (boot-menu password = console password) is an explicit,
# off-by-default build option; the default image carries no policy file, so Setup leaves the hash.
polsrc=$(sed -n '/^stage_boot_menu_policy() {$/,/^}$/p' "$BUILD")
if [[ -z $polsrc ]]; then
  bad "build-qcow2.sh has no stage_boot_menu_policy()"
else
  pol() { rm -rf "$work/payload"; mkdir -p "$work/payload"
    bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
      BOOT_MENU_FROM_CONSOLE=$1
      $polsrc
      stage_boot_menu_policy '$work/payload'"; }
  pol 0 && [[ ! -e $work/payload/boot-menu-password ]] && pass "default build: no boot-menu policy (design B: Setup leaves the random hash)" || bad "default build staged a boot-menu policy"
  pol 1 && [[ $(cat "$work/payload/boot-menu-password" 2>/dev/null) == console ]] && pass "--boot-menu-password-from-console stages the design-A policy" || bad "design-A option not staged"
fi
grep -q -- '--boot-menu-password-from-console' "$BUILD" && pass "build-qcow2.sh documents --boot-menu-password-from-console" || bad "no --boot-menu-password-from-console option"
INSTALL01="$ROOT/packaging/image/scripts/01-install-amastan-host.sh"
grep -qF '/etc/amastan/boot-menu-password' "$INSTALL01" && pass "01-install installs the policy only when staged" || bad "01-install does not handle the boot-menu policy"
# NR-2: the proof build is visible in the image: marker, image-policy line, console banner.
grep -qF '/etc/amastan/proof-build' "$INSTALL01" && pass "01-install writes /etc/amastan/proof-build for a proof build" || bad "no proof-build marker in the image"
grep -qF 'proof_build=yes' "$INSTALL01" && pass "image-policy records proof_build=yes" || bad "image-policy does not record a proof build"
grep -qE 'PROOF BUILD.*>>[[:space:]]*/etc/issue' "$INSTALL01" && pass "the console banner (/etc/issue) says PROOF BUILD" || bad "no PROOF BUILD line in /etc/issue"
grep -q -- '--proof-build' "$BUILD" && pass "build-qcow2.sh documents --proof-build" || bad "no --proof-build option"
grep -q -- '--grub-pbkdf2-file' "$BUILD" && grep -q 'IMAGE_GRUB_PBKDF2_FILE' "$BUILD" \
  && pass "build-qcow2.sh takes --grub-pbkdf2-file / IMAGE_GRUB_PBKDF2_FILE" || bad "build-qcow2.sh has no --grub-pbkdf2-file option"
STAGE="$ROOT/packaging/image/scripts/02-stage-appliance-tag.sh"
grep -qE 'install-host-branding\.sh" "\$\{BRANDING_ARGS\[@\]\}"' "$STAGE" && grep -qF 'BRANDING_ARGS=(--grub-pbkdf2-file "$GRUB_HASH_FILE")' "$STAGE" \
  && pass "02-stage-appliance-tag.sh calls install-host-branding.sh with --grub-pbkdf2-file" || bad "02-stage-appliance-tag.sh does not pass --grub-pbkdf2-file"

# 9. Packer listens on loopback only (HTTP seed server and the SSH forward).
PKR="$ROOT/packaging/image/packer.pkr.hcl"
grep -qE '^\s*http_bind_address\s*=\s*"127\.0\.0\.1"' "$PKR" && pass "packer http_bind_address = 127.0.0.1" || bad "packer http_bind_address not 127.0.0.1"
grep -qF '["-netdev", "user,id=user.0,net=${local.qemu_user_net},host=${local.qemu_user_host},hostfwd=tcp:127.0.0.1:{{ .SSHHostPort }}-:22"]' "$PKR" \
  && pass "packer SSH forward bound to 127.0.0.1 (qemuargs -netdev)" || bad "packer SSH forward not bound to loopback"
grep -vE '^\s*#' "$PKR" | grep -qE 'hostfwd=tcp::' && bad "packer still has an all-interfaces hostfwd" || pass "no all-interfaces hostfwd in packer.pkr.hcl"

if [[ $fail -ne 0 ]]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS"

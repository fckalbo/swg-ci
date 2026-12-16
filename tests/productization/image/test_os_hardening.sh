#!/usr/bin/env bash
# W4-OS: Ubuntu 24.04 appliance image hardening — fixture and provision-path gates.
# Acceptance: CIS exceptions parse; package-set fails on forbidden fixture; sysctl/sshd
# drop-ins are referenced from the provision path; unattended-upgrades is security-only
# with no auto-reboot and kernel/docker/containerd held.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_os_hardening
FIX="$REPO_ROOT/tests/productization/image/fixtures/hardening"
FILES="$REPO_ROOT/packaging/image/files"
SCRIPTS="$REPO_ROOT/packaging/image/scripts"
PKR="$REPO_ROOT/packaging/image/packer.pkr.hcl"
README="$REPO_ROOT/packaging/image/README.md"
EXCEPTIONS="$REPO_ROOT/packaging/image/cis-exceptions.txt"
FORBIDDEN="$REPO_ROOT/packaging/image/package-forbidden.txt"
CIS_CHECK="$SCRIPTS/check-cis-l1.sh"
PKG_CHECK="$SCRIPTS/check-package-set.sh"
HARDEN="$SCRIPTS/04-harden-os.sh"
BUILD_QCOW="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

# --- required committed artefacts ------------------------------------------------------------
[[ -f $EXCEPTIONS ]] || die "missing $EXCEPTIONS (CIS exceptions list)"
[[ -f $FORBIDDEN ]] || die "missing $FORBIDDEN (forbidden package list)"
[[ -x $CIS_CHECK ]] || die "missing executable $CIS_CHECK"
[[ -x $PKG_CHECK ]] || die "missing executable $PKG_CHECK"
[[ -x $HARDEN ]] || die "missing executable $HARDEN"
[[ -f $FILES/sysctl.d-99-amastan-hardening.conf ]] || die "missing sysctl hardening drop-in"
[[ -f $FILES/sshd_config.d-amastan-hardening.conf ]] || die "missing sshd hardening drop-in"
[[ -f $FILES/apt-conf.d-20auto-upgrades ]] || die "missing apt 20auto-upgrades"
[[ -f $FILES/apt-conf.d-50unattended-upgrades ]] || die "missing apt 50unattended-upgrades"
[[ -f $FILES/apt-preferences.d-amastan-holds ]] || die "missing apt preferences holds"
[[ -f $FILES/systemd-apt-daily.service.d-amastan-timeout.conf ]] || \
  die "missing apt-daily timeout drop-in (offline must not stall boot)"
[[ -f $FILES/systemd-apt-daily-upgrade.service.d-amastan-timeout.conf ]] || \
  die "missing apt-daily-upgrade timeout drop-in"

# --- exceptions list parses; every skipped id must appear ------------------------------------
"$CIS_CHECK" --validate-exceptions "$EXCEPTIONS" || die "cis-exceptions.txt does not parse"
mapfile -t EXC_IDS < <("$CIS_CHECK" --list-exception-ids "$EXCEPTIONS")
[[ ${#EXC_IDS[@]} -gt 0 ]] || die "cis-exceptions.txt has no exception ids"

# A dry run that reports SKIPPED ids must list only ids present in the exceptions file.
SKIP_OUT=$("$CIS_CHECK" --list-skipped-ids --rootfs "$FIX/cis-ok-rootfs" 2>/dev/null || true)
if [[ -n ${SKIP_OUT:-} ]]; then
  while IFS= read -r sid; do
    [[ -z $sid || $sid == \#* ]] && continue
    found=0
    for e in "${EXC_IDS[@]}"; do
      [[ $e == "$sid" ]] && found=1 && break
    done
    [[ $found -eq 1 ]] || die "skipped CIS id '$sid' is not in cis-exceptions.txt"
  done <<<"$SKIP_OUT"
fi
pass "exceptions list parses; skipped ids are listed"

# --- package-set: forbidden fixture fails; clean fixture passes ------------------------------
if "$PKG_CHECK" --rootfs "$FIX/forbidden-rootfs"; then
  die "package-set check must FAIL when ubuntu-pro-client is present in fixture rootfs"
fi
pass "package-set fails on forbidden fixture (ubuntu-pro-client)"

"$PKG_CHECK" --rootfs "$FIX/clean-rootfs" || die "package-set must PASS on clean fixture"
pass "package-set passes on clean fixture"

# Inject a forbidden name into a temp copy of the clean fixture and expect failure.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cp -a "$FIX/clean-rootfs/." "$TMP/rootfs/"
printf '\nPackage: build-essential\nStatus: install ok installed\n\n' >>"$TMP/rootfs/var/lib/dpkg/status"
if "$PKG_CHECK" --rootfs "$TMP/rootfs"; then
  die "package-set must FAIL when build-essential is injected into a clean fixture"
fi
pass "package-set fails when forbidden package is injected"

# --- CIS check: unexplained fail fails; listed exception passes ------------------------------
# cis-fail-rootfs intentionally omits hardening files / weak sshd.
if "$CIS_CHECK" --rootfs "$FIX/cis-fail-rootfs" --exceptions "$EXCEPTIONS"; then
  die "CIS check must FAIL on cis-fail-rootfs without covering exceptions for every fail"
fi
pass "CIS check fails on weak fixture"

"$CIS_CHECK" --rootfs "$FIX/cis-ok-rootfs" --exceptions "$EXCEPTIONS" || \
  die "CIS check must PASS on cis-ok-rootfs (only listed exceptions)"
pass "CIS check passes on hardened fixture"

# --- unattended-upgrades: security pocket only; never auto-reboot; holds ---------------------
UU="$FILES/apt-conf.d-50unattended-upgrades"
grep -q 'Allowed-Origins' "$UU" || die "50unattended-upgrades missing Allowed-Origins"
grep -qE '\$\{distro_id\}:\$\{distro_codename\}-security|"\$\{distro_id\}:\$\{distro_codename\}-security"' "$UU" || \
  grep -q '${distro_id}:${distro_codename}-security' "$UU" || \
  die "50unattended-upgrades must allow only the security pocket"
if grep -vE '^\s*//' "$UU" | grep -qE -- '-updates|"\$\{distro_id\}:\$\{distro_codename\}"'; then
  # bare release pocket or -updates must not be an active Allowed-Origins entry
  if grep -vE '^\s*//' "$UU" | grep -qE 'Allowed-Origins|\$\{distro_codename\}-updates|\$\{distro_codename\}"'; then
    if grep -vE '^\s*(//|#)' "$UU" | grep -q '${distro_codename}-updates'; then
      die "50unattended-upgrades must not auto-upgrade the updates pocket"
    fi
  fi
fi
grep -qE 'Automatic-Reboot\s+"false"' "$UU" || die "Automatic-Reboot must be \"false\""
grep -qiE 'Package-Blacklist' "$UU" || die "Package-Blacklist required"
grep -qiE '"linux-' "$UU" || grep -qiE 'linux-' "$UU" || die "kernel packages must be blacklisted until W4-U"
grep -qiE 'docker' "$UU" || die "docker* must be blacklisted until W4-U"
grep -qiE 'containerd' "$UU" || die "containerd* must be blacklisted until W4-U"
! grep -qiE 'ubuntu-pro|ubuntu-advantage|esm\.ubuntu' "$UU" "$FILES/apt-conf.d-20auto-upgrades" || \
  die "unattended-upgrades configs must not phone home to Ubuntu Pro / ESM"

HOLDS="$FILES/apt-preferences.d-amastan-holds"
grep -qiE 'Package:\s*linux-' "$HOLDS" || grep -qiE 'Package: linux-' "$HOLDS" || \
  die "apt preferences must hold linux-* until W4-U"
grep -qiE 'Package:\s*docker' "$HOLDS" || die "apt preferences must hold docker*"
grep -qiE 'Package:\s*containerd' "$HOLDS" || die "apt preferences must hold containerd*"
grep -qE 'Pin-Priority:\s*-' "$HOLDS" || die "holds must use negative Pin-Priority"
pass "unattended-upgrades security-only, no reboot, holds present"

# Offline must not stall boot: short TimeoutStartSec on apt daily units.
grep -qE 'TimeoutStartSec=' "$FILES/systemd-apt-daily.service.d-amastan-timeout.conf" || \
  die "apt-daily drop-in needs TimeoutStartSec"
grep -qE 'TimeoutStartSec=' "$FILES/systemd-apt-daily-upgrade.service.d-amastan-timeout.conf" || \
  die "apt-daily-upgrade drop-in needs TimeoutStartSec"
pass "apt daily timers have start timeouts (offline-friendly)"

# --- sysctl + sshd drop-ins present and referenced from provision ----------------------------
SYSCTL="$FILES/sysctl.d-99-amastan-hardening.conf"
grep -qE 'net\.ipv4\.conf\.all\.rp_filter\s*=\s*1' "$SYSCTL" || die "sysctl missing rp_filter=1"
grep -qE 'net\.ipv4\.conf\.all\.accept_redirects\s*=\s*0' "$SYSCTL" || die "sysctl missing accept_redirects=0"
grep -qE 'net\.ipv4\.conf\.all\.send_redirects\s*=\s*0' "$SYSCTL" || die "sysctl missing send_redirects=0"
grep -qE 'net\.ipv4\.conf\.all\.accept_source_route\s*=\s*0' "$SYSCTL" || die "sysctl missing accept_source_route=0"

SSHD="$FILES/sshd_config.d-amastan-hardening.conf"
grep -qE '^PasswordAuthentication\s+no' "$SSHD" || die "sshd hardening must set PasswordAuthentication no"
grep -qE '^PermitRootLogin\s+no' "$SSHD" || die "sshd hardening must set PermitRootLogin no"
grep -qE '^KbdInteractiveAuthentication\s+no' "$SSHD" || die "sshd hardening must set KbdInteractiveAuthentication no"
# Breakglass remains the support path; product SSH stays masked until the window opens.
grep -q 'sshd_config.d-amastan-breakglass.conf' "$SCRIPTS/01-install-amastan-host.sh" || \
  die "01-install-amastan-host.sh must still install breakglass sshd drop-in"

# Harden script (or 01) must install the new drop-ins.
grep -q 'sysctl.d-99-amastan-hardening.conf' "$HARDEN" || \
  die "04-harden-os.sh must install sysctl.d-99-amastan-hardening.conf"
grep -q 'sshd_config.d-amastan-hardening.conf' "$HARDEN" || \
  die "04-harden-os.sh must install sshd_config.d-amastan-hardening.conf"
grep -q '50unattended-upgrades' "$HARDEN" || die "04-harden-os.sh must install unattended-upgrades config"
grep -q 'unattended-upgrades' "$HARDEN" || die "04-harden-os.sh must install unattended-upgrades package"
grep -q 'check-package-set.sh' "$HARDEN" || die "04-harden-os.sh must invoke package-set check"
grep -q 'check-cis-l1.sh' "$HARDEN" || die "04-harden-os.sh must invoke CIS L1 check"
pass "sysctl/sshd drop-ins and harden script wiring"

# Packer must run the harden provisioner before sanitize.
grep -q 'packaging/image/scripts/04-harden-os.sh' "$PKR" || \
  die "packer.pkr.hcl must list 04-harden-os.sh"
# Order: 01-install before 04-harden before 99-sanitize
mapfile -t SCRIPT_LINES < <(grep -n 'packaging/image/scripts/' "$PKR" | grep -E '01-install|04-harden|99-sanitize')
echo "${SCRIPT_LINES[*]}" | grep -q '01-install' || die "packer missing 01-install"
echo "${SCRIPT_LINES[*]}" | grep -q '04-harden' || die "packer missing 04-harden"
echo "${SCRIPT_LINES[*]}" | grep -q '99-sanitize' || die "packer missing 99-sanitize"
line01=$(grep -n '01-install-amastan-host.sh' "$PKR" | head -1 | cut -d: -f1)
line04=$(grep -n '04-harden-os.sh' "$PKR" | head -1 | cut -d: -f1)
line99=$(grep -n '99-sanitize.sh' "$PKR" | head -1 | cut -d: -f1)
[[ -n $line01 && -n $line04 && -n $line99 ]] || die "could not resolve packer script order lines"
(( line01 < line04 && line04 < line99 )) || \
  die "packer order must be 01-install ($line01) < 04-harden ($line04) < 99-sanitize ($line99)"
pass "packer runs 04-harden-os.sh between install and sanitize"

# build-qcow2 host hook: validate lists before Packer (no full image required).
grep -qE 'check-cis-l1\.sh|check-package-set\.sh' "$BUILD_QCOW" || \
  die "build-qcow2.sh must invoke CIS/package-set validation hooks"
pass "build-qcow2.sh references hardening check hooks"

# --- README documents profile ----------------------------------------------------------------
grep -qiE 'hardening|CIS|unattended-upgrades|exceptions' "$README" || \
  die "packaging/image/README.md must document the hardening profile"
grep -qiE 'cis-exceptions' "$README" || die "README must name cis-exceptions.txt location"
grep -qiE 'proof.?build|customer' "$README" || die "README must distinguish proof builds vs customer publishes"
grep -qiE 'Ubuntu Pro|ubuntu pro' "$README" || die "README must state Ubuntu Pro is out of scope (free 24.04 LTS only)"
pass "README documents hardening, exceptions, proof vs customer, no Ubuntu Pro"

# Harden / files must source lib-provision when run as packer provisioner.
grep -q 'source /var/lib/amastan-build/lib-provision.sh' "$HARDEN" || die "04-harden-os.sh must source /var/lib/amastan-build/lib-provision.sh"

# No Ubuntu Pro enablement in owned image packaging (mentions in purge/forbid/checks are OK).
if grep -RniE 'ubuntu-pro|ubuntu-advantage|esm\.ubuntu' \
  "$REPO_ROOT/packaging/image/files" "$REPO_ROOT/packaging/image/http" \
  "$REPO_ROOT/packaging/image/packer.pkr.hcl" 2>/dev/null \
  | grep -viE 'forbidden|must not|out of scope|no Ubuntu Pro|never|purge|blacklist|Package-Blacklist'; then
  die "owned packaging/image files/http/packer must not enable Ubuntu Pro / ESM"
fi
# scripts may name Pro packages only to purge them or to reject ESM origins.
if grep -RniE 'apt-get install.*ubuntu-pro|apt-get install.*ubuntu-advantage|Allowed-Origins.*ESM|esm\.ubuntu\.com' \
  "$REPO_ROOT/packaging/image/scripts" 2>/dev/null \
  | grep -viE 'must not|purge|forbidden'; then
  die "04-harden/check scripts must not apt-install or allow Ubuntu Pro / ESM"
fi
# Every apt install form that names a Pro package fails, wherever "install" and the flags sit: apt,
# apt-get, aptitude, the provisioners' amastan_apt_get wrapper, backslash-continued package lists.
# Read as logical lines (backslash-newline joined, shell/YAML comments dropped); no exemption words.
PRO_INSTALL_RX='(^|[^[:alnum:]_.-])(apt|apt-get|aptitude|[[:alnum:]_]*apt_get)[[:space:]]([^;&|]*[[:space:]])?(re)?install[[:space:]][^;&|]*ubuntu-(pro|advantage)'
pro_install_hits() { # FILE...: print "FILE: logical line" for each Pro install
  local f
  for f in "$@"; do
    sed -E -e ':a' -e '/\\$/{N' -e 's/\\\n//' -e 'ba' -e '}' -e 's/(^|[[:space:]])#.*$//' "$f" \
      | grep -iE "$PRO_INSTALL_RX" | awk -v f="$f" '{print f ": " $0}' || true
  done
}
mapfile -t PRO_SCAN < <(find "$REPO_ROOT/packaging/image/scripts" "$REPO_ROOT/packaging/image/files" \
  "$REPO_ROOT/packaging/image/http" -type f; printf '%s\n' "$PKR")
[[ ${#PRO_SCAN[@]} -gt 3 ]] || die "found no packaging/image files to scan for Pro installs"
PRO_HITS=$(pro_install_hits "${PRO_SCAN[@]}")
[[ -z $PRO_HITS ]] || die "owned packaging/image must not apt-install Ubuntu Pro / ESM packages: $PRO_HITS"
# Negative fixtures: each install form must be caught.
PRO_BAD=(
  'apt-get install ubuntu-pro-client'
  'apt-get install -y ubuntu-pro-client'
  'apt-get -y install ubuntu-pro-client'
  'apt-get --yes install ubuntu-advantage-tools'
  'apt-get -qq install ubuntu-pro-client-l10n'
  'apt install ubuntu-pro-client'
  'apt -y install ubuntu-pro-client'
  'aptitude install -y ubuntu-pro-client'
  'apt-get reinstall ubuntu-pro-client'
  'sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y -qq ubuntu-pro-client'
  '/usr/bin/apt-get install --no-install-recommends "ubuntu-pro-client=32.3"'
  'amastan_apt_get install -y -qq ubuntu-pro-client'
  $'amastan_apt_get install -y -qq \\\n  curl \\\n  ubuntu-advantage-tools'
  'if true; then apt-get install -y ubuntu-pro-client; fi'
  'apt-get install -y ubuntu-pro-client # must not (purge later)'
  '  - curtin in-target -- apt-get install -y ubuntu-pro-client'
)
# Lines that only purge, query or name Pro packages (04-harden-os.sh) must not be caught.
PRO_OK=(
  'for pkg in ubuntu-advantage-tools ubuntu-pro-client ubuntu-pro-client-l10n; do'
  '    amastan_apt_get purge -y -qq "$pkg" || die "failed to purge $pkg (must not remain)"'
  'amastan_apt_get purge -y -qq ubuntu-pro-client'
  'amastan_apt_get install -y -qq unattended-upgrades'
  'amastan_apt_get install -y -qq unattended-upgrades && amastan_apt_get purge -y ubuntu-pro-client'
  '# never apt-get install ubuntu-pro-client'
  'dpkg -s ubuntu-pro-client >/dev/null 2>&1'
  'apt-cache policy ubuntu-pro-client'
)
mkdir -p "$TMP/pro"
n=0
for form in "${PRO_BAD[@]}"; do
  n=$((n + 1)); printf '%s\n' "$form" >"$TMP/pro/bad-$n.sh"
  [[ -n $(pro_install_hits "$TMP/pro/bad-$n.sh") ]] || die "Pro install form not caught: $form"
done
for line in "${PRO_OK[@]}"; do
  n=$((n + 1)); printf '%s\n' "$line" >"$TMP/pro/ok-$n.sh"
  [[ -z $(pro_install_hits "$TMP/pro/ok-$n.sh") ]] || die "purge/query line wrongly caught as a Pro install: $line"
done
pass "no Ubuntu Pro enablement in owned packaging/image paths"

# --- round-2: versioned forbidden packages must fail closed (pattern match) -----------------
# Exact-name-only matching misses gcc-12 / linux-headers-<ver>; patterns must catch them.
[[ -f $FIX/versioned-forbidden-rootfs/var/lib/dpkg/status ]] || \
  die "missing fixture versioned-forbidden-rootfs (gcc-12 / linux-headers-*)"
if "$PKG_CHECK" --rootfs "$FIX/versioned-forbidden-rootfs"; then
  die "package-set must FAIL when versioned gcc-12 / linux-headers-* are present (pattern match)"
fi
pass "package-set fails on versioned gcc-* / linux-headers-* names"

# --- round-2: honest naming (Amastan hardening baseline, not CIS Level 1) --------------------
CIS_OK_OUT=$("$CIS_CHECK" --rootfs "$FIX/cis-ok-rootfs" --exceptions "$EXCEPTIONS" 2>&1) || \
  die "CIS/amastan check must still PASS on cis-ok-rootfs for honesty naming probe"
printf '%s\n' "$CIS_OK_OUT" | grep -qiE 'CIS L1 compliant|CIS Level 1 compliant|CIS L1 pass' && \
  die "checker must never print CIS L1 compliant/pass (Amastan hardening baseline only)"
grep -qiE 'Amastan hardening baseline|CIS-aligned' "$README" || \
  die "README must describe an Amastan hardening baseline / CIS-aligned subset (not CIS Level 1)"
grep -qiE 'CIS L1 compliant|CIS Level 1 compliant' "$README" && \
  die "README must not claim CIS L1 / Level 1 compliance"
grep -qE '^AMASTAN-[0-9]+[[:space:]]' "$EXCEPTIONS" || \
  die "cis-exceptions.txt must list AMASTAN-n ids for non-CIS controls (holds / UU)"
pass "honest naming: Amastan baseline, AMASTAN-n exceptions, no CIS L1 compliant claim"

# --- W4a release proof: base-install leftovers, the gcc-*-base runtime exception, purge hits ----------
# The live image failed the gate with telnet, landscape-common, linux-headers-* (never purged) and
# gcc-14-base (runtime base package of libgcc-s1, wrongly caught by gcc-*).
LEFT=$(mktemp -d)
cp -a "$FIX/clean-rootfs/." "$LEFT/rootfs/"
for p in telnet landscape-common linux-headers-6.8.0-155-generic linux-headers-generic gcc-14-base; do
  printf '\nPackage: %s\nStatus: install ok installed\n\n' "$p" >>"$LEFT/rootfs/var/lib/dpkg/status"
done
HITS=$("$PKG_CHECK" --rootfs "$LEFT/rootfs" --print-hits) || die "--print-hits must exit 0"
for p in telnet landscape-common linux-headers-6.8.0-155-generic linux-headers-generic; do
  printf '%s\n' "$HITS" | grep -qx "$p" || die "--print-hits must list $p"
done
printf '%s\n' "$HITS" | grep -qx 'gcc-14-base' && die "gcc-14-base is a required runtime base package (exception !gcc-*-base)"
if "$PKG_CHECK" --rootfs "$LEFT/rootfs"; then
  die "gate must still FAIL with telnet/landscape-common/linux-headers present"
fi
GCCBASE=$(mktemp -d)
cp -a "$FIX/clean-rootfs/." "$GCCBASE/rootfs/"
printf '\nPackage: gcc-14-base\nStatus: install ok installed\n\n' >>"$GCCBASE/rootfs/var/lib/dpkg/status"
"$PKG_CHECK" --rootfs "$GCCBASE/rootfs" || die "gate must PASS with only gcc-14-base (runtime exception)"
for c in gcc-14 gcc-14-x86-64-linux-gnu gcc; do
  CC=$(mktemp -d); cp -a "$FIX/clean-rootfs/." "$CC/rootfs/"
  printf '\nPackage: gcc-14-base\nStatus: install ok installed\n\nPackage: %s\nStatus: install ok installed\n\n' "$c" >>"$CC/rootfs/var/lib/dpkg/status"
  if "$PKG_CHECK" --rootfs "$CC/rootfs" 2>/dev/null; then
    die "compiler $c must stay forbidden next to the gcc-*-base exception"
  fi
  rm -rf "$CC"
done
grep -q -- '--print-hits' "$HARDEN" || die "04-harden-os.sh must purge every --print-hits match"
grep -q 'rm -f /etc/ssh/sshd_config.d/50-cloud-init.conf' "$HARDEN" || die "04-harden-os.sh must remove the installer's build-time sshd drop-in (PasswordAuthentication yes)"
grep -q '^!gcc-\*-base' "$FORBIDDEN" || die "package-forbidden.txt must carry the commented !gcc-*-base exception"
rm -rf "$LEFT" "$GCCBASE"
pass "base-install leftovers purged by list; gcc-*-base runtime exception only; compilers still forbidden"

printf '%s: OK\n' "$ME"

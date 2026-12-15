#!/usr/bin/env bash
# W4-HW-b: cloud-init datasource pinned to NoCloud / None so first boot never
# probes VMware or Azure.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_hw_b_cloud_init_datasource
CFG="$REPO_ROOT/packaging/image/files/cloud.cfg.d-99-amastan-datasource.cfg"
PLATFORM="$REPO_ROOT/packaging/image/scripts/05-platform-support.sh"
INSTALL="$REPO_ROOT/packaging/image/scripts/01-install-amastan-host.sh"
SANITIZE="$REPO_ROOT/packaging/image/scripts/99-sanitize.sh"
USER_DATA="$REPO_ROOT/packaging/image/http/user-data"

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -f $CFG ]] || die "missing $CFG"

# Must list NoCloud and None only (order may vary; None last is conventional).
grep -qE 'datasource_list:' "$CFG" || die "cfg must set datasource_list"
grep -qE 'NoCloud' "$CFG" || die "cfg must include NoCloud"
grep -qE 'None' "$CFG" || die "cfg must include None"
# Must not enable VMware / Azure / Ec2 / GCE / OpenStack probing.
for bad in VMware Azure Ec2 GCE OpenStack ConfigDrive CloudStack; do
  if grep -qE "\\b${bad}\\b" "$CFG"; then
    die "datasource pin must not include $bad"
  fi
done
# Fail closed: list must not be a wildcard / empty allow-all.
grep -qiE 'datasource_list:\s*\*' "$CFG" && die "datasource_list must not be *"
pass "datasource_list is NoCloud + None only"

prov=""
if [[ -f $PLATFORM ]]; then
  prov=$PLATFORM
elif grep -q '99-amastan-datasource' "$INSTALL"; then
  prov=$INSTALL
else
  die "provision must install cloud.cfg.d-99-amastan-datasource.cfg"
fi
grep -q '99-amastan-datasource' "$prov" \
  || die "$prov must install 99-amastan-datasource.cfg"
grep -q '/etc/cloud/cloud.cfg.d' "$prov" \
  || die "$prov must install into /etc/cloud/cloud.cfg.d/"
pass "provision installs datasource pin"

# Sanitize must not remove the pin (it may clear instance data).
if grep -q '99-amastan-datasource' "$SANITIZE"; then
  die "99-sanitize.sh must not delete the Amastan datasource pin"
fi
grep -q '99-installer.cfg' "$SANITIZE" || true  # installer cfg removal is fine
pass "sanitize leaves datasource pin alone"

# Autoinstall seed stays nocloud (build path); pin protects customer first boot.
grep -qiE 'nocloud|NoCloud' "$USER_DATA" \
  || die "user-data build path must remain nocloud-compatible"
pass "user-data build path remains nocloud-compatible"

printf '%s: OK\n' "$ME"

#!/usr/bin/env bash
# F-117 package version resolution (one source: pilot-connector/VERSION).
# Run: bash tests/pilot/test_swg_agent_version.sh
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIB="${REPO_ROOT}/scripts/pilot/lib-swg-agent-version.sh"
# shellcheck source=scripts/pilot/lib-swg-agent-version.sh
source "${LIB}"

die() { printf 'test_swg_agent_version: %s\n' "$*" >&2; exit 1; }
ok() { printf 'ok: %s\n' "$*"; }

tmp="$(mktemp -d "${TMPDIR:-/tmp}/swg-agent-ver.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# Fake ROOT with a VERSION file.
mkdir -p "${tmp}/root/pilot-connector"
printf '1.1.0\n' >"${tmp}/root/pilot-connector/VERSION"

# Default (shipped): reads VERSION file.
unset SWG_AGENT_VERSION SWG_AGENT_LAB || true
resolve_swg_agent_version "${tmp}/root" || die "shipped resolve from VERSION failed"
[[ "${SWG_AGENT_VERSION}" == "1.1.0" ]] || die "expected 1.1.0 got ${SWG_AGENT_VERSION}"
ok "shipped defaults to VERSION file (1.1.0)"

# Lab stamps -lab.
unset SWG_AGENT_VERSION || true
SWG_AGENT_LAB=1
resolve_swg_agent_version "${tmp}/root" || die "lab resolve failed"
[[ "${SWG_AGENT_VERSION}" == "1.1.0-lab" ]] || die "expected 1.1.0-lab got ${SWG_AGENT_VERSION}"
ok "SWG_AGENT_LAB=1 stamps <VERSION>-lab"
unset SWG_AGENT_LAB

# Lab does not double-suffix an override that already ends in -lab.
SWG_AGENT_VERSION='9.9.9-lab'
SWG_AGENT_LAB=1
resolve_swg_agent_version "${tmp}/root" || die "lab no-double failed"
[[ "${SWG_AGENT_VERSION}" == "9.9.9-lab" ]] || die "double -lab: got ${SWG_AGENT_VERSION}"
ok "lab does not double-append -lab"
unset SWG_AGENT_LAB SWG_AGENT_VERSION

# Override wins over file (shipped).
SWG_AGENT_VERSION='2.3.4'
resolve_swg_agent_version "${tmp}/root" || die "override resolve failed"
[[ "${SWG_AGENT_VERSION}" == "2.3.4" ]] || die "override lost: ${SWG_AGENT_VERSION}"
ok "SWG_AGENT_VERSION override wins"
unset SWG_AGENT_VERSION

# Shipped refuses empty (no file, no override).
mkdir -p "${tmp}/empty/pilot-connector"
unset SWG_AGENT_VERSION SWG_AGENT_LAB || true
if resolve_swg_agent_version "${tmp}/empty" 2>/dev/null; then
  die "shipped empty version must refuse"
fi
ok "shipped refuses empty version"

# Shipped refuses -lab.
SWG_AGENT_VERSION='1.1.0-lab'
if resolve_swg_agent_version "${tmp}/root" 2>/dev/null; then
  die "shipped -lab must refuse"
fi
ok "shipped refuses version ending in -lab"
unset SWG_AGENT_VERSION

# Shipped refuses non-dotted-digits.
for bad in 'v1.1.0' '1' '1.1.0.x' 'abc' '1..0' '1.1.0+3'; do
  SWG_AGENT_VERSION="${bad}"
  if resolve_swg_agent_version "${tmp}/root" 2>/dev/null; then
    die "shipped must refuse '${bad}'"
  fi
  unset SWG_AGENT_VERSION
done
ok "shipped refuses non-dotted-digits"

# File base helper (MSI ProductVersion source).
base="$(swg_agent_version_file_base "${tmp}/root")"
[[ "${base}" == "1.1.0" ]] || die "file base expected 1.1.0 got ${base}"
ok "swg_agent_version_file_base reads VERSION"

# Packager / Makefile must source this lib (wiring smoke — no Go build).
grep -q 'lib-swg-agent-version.sh' "${REPO_ROOT}/scripts/pilot/package-swg-agent-windows.sh" \
  || die "packager must source lib-swg-agent-version.sh"
grep -q 'resolve_swg_agent_version' "${REPO_ROOT}/scripts/pilot/package-swg-agent-windows.sh" \
  || die "packager must call resolve_swg_agent_version"
grep -q 'SWG-Agent.version' "${REPO_ROOT}/scripts/pilot/package-swg-agent-windows.sh" \
  || die "packager must write SWG-Agent.version"
grep -q 'pilot-connector/VERSION' "${REPO_ROOT}/Makefile" \
  || die "Makefile must default SWG_AGENT_VERSION from pilot-connector/VERSION"
grep -q 'swg_agent_version_file_base\|pilot-connector/VERSION' "${REPO_ROOT}/scripts/pilot/build-swg-agent-msi.sh" \
  || die "MSI builder must take ProductVersion from VERSION file"
[[ -f "${REPO_ROOT}/pilot-connector/VERSION" ]] || die "pilot-connector/VERSION missing"
grep -qx '1.1.0' "${REPO_ROOT}/pilot-connector/VERSION" || die "VERSION must be 1.1.0"
ok "packager/Makefile/MSI/VERSION wiring"

echo "test_swg_agent_version: OK"

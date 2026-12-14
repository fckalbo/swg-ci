#!/usr/bin/env bash
# CI-like check: shell syntax, install-script DRY_RUN render, systemd-analyze verify (no root).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL="${ROOT}/scripts/runtime/install-amastan-selftest-systemd.sh"
WAIT_READY="${ROOT}/scripts/appliance/wait-ready-m2.sh"

bash -n "${INSTALL}"
bash -n "${WAIT_READY}"

if ! command -v systemd-analyze >/dev/null 2>&1; then
  echo "ERROR: systemd-analyze not found (need systemd on the host)" >&2
  exit 1
fi

FIXTURE_ROOT="$(mktemp -d)"
trap 'rm -rf "${FIXTURE_ROOT}"' EXIT
FAKE_BIN="${FIXTURE_ROOT}/bin/amastan"
install -d -m 0755 "${FIXTURE_ROOT}/bin" "${FIXTURE_ROOT}/systemd" "${FIXTURE_ROOT}/tmpfiles.d"
printf '#!/bin/sh\nexit 0\n' >"${FAKE_BIN}"
chmod 0755 "${FAKE_BIN}"

export DRY_RUN=1
export AMASTAN_TEST_VM=1
export SYSTEMD_UNIT_DIR="${FIXTURE_ROOT}/systemd"
export TMPFILES_DIR="${FIXTURE_ROOT}/tmpfiles.d"
export AMASTAN_BIN="${FAKE_BIN}"
export SWG_USER="${USER:-swg}"
export SWG_PROJECT_DIR="${ROOT}"

"${INSTALL}"

for u in amastan-selftest.service amastan-selftest.timer amastan-selftest.path; do
  test -f "${FIXTURE_ROOT}/systemd/${u}"
  echo "==> systemd-analyze verify ${u}"
  systemd-analyze verify "${FIXTURE_ROOT}/systemd/${u}"
done

grep -Fq "ExecStartPre=-${WAIT_READY}" "${FIXTURE_ROOT}/systemd/amastan-selftest.service"
grep -q 'StateDirectory=amastan/selftest' "${FIXTURE_ROOT}/systemd/amastan-selftest.service"
grep -q '\-\-state-dir /var/lib/amastan/selftest' "${FIXTURE_ROOT}/systemd/amastan-selftest.service"
grep -q 'ExecStopPost=-/bin/rm -f /run/ai-swg/selftest.request' "${FIXTURE_ROOT}/systemd/amastan-selftest.service"
grep -q 'OnBootSec=10min' "${FIXTURE_ROOT}/systemd/amastan-selftest.timer"
grep -q 'selftest.request' "${FIXTURE_ROOT}/systemd/amastan-selftest.path"
test -f "${FIXTURE_ROOT}/tmpfiles.d/amastan-ai-swg-run.conf"

# Service must not be enabled via [Install] (timer/path only).
! grep -q '^\[Install\]' "${FIXTURE_ROOT}/systemd/amastan-selftest.service"

echo "==> negative: no test-VM marker, DRY_RUN=0 → exit 2"
set +e
neg_out="$(
  env -i HOME="${HOME}" PATH="${PATH}" USER="${USER:-}" \
    DRY_RUN=0 \
    bash "${INSTALL}" 2>&1
)"
neg_rc=$?
set -e
if [[ "${neg_rc}" -ne 2 ]]; then
  echo "FAIL: expected exit 2, got ${neg_rc}" >&2
  echo "${neg_out}" >&2
  exit 1
fi
case "${neg_out}" in
  *REFUSED*) ;;
  *)
    echo "FAIL: negative test output missing REFUSED" >&2
    echo "${neg_out}" >&2
    exit 1
    ;;
esac
echo "negative test OK (rc=${neg_rc})"

echo "PASS verify-amastan-selftest-systemd"

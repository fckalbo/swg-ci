#!/usr/bin/env bash
# Install amastan-selftest systemd units (designated test VMs only — not the lab appliance).
# Doc 24 §7 / slice E-2. Results: /var/lib/amastan/selftest/ (amastan selftest --json).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

DRY_RUN="${DRY_RUN:-0}"
SYSTEMD_UNIT_DIR="${SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
TMPFILES_DIR="${TMPFILES_DIR:-/etc/tmpfiles.d}"
AMASTAN_BIN="${AMASTAN_BIN:-/usr/local/bin/amastan}"
SWG_USER="${SWG_USER:-swg}"
SWG_HOME="$(getent passwd "${SWG_USER}" 2>/dev/null | cut -d: -f6 || true)"
PROJECT="${SWG_PROJECT_DIR:-${SWG_HOME:-/home/swg}/swg-project}"
WAIT_READY="${PROJECT}/scripts/appliance/wait-ready-m2.sh"

refuse_lab_appliance() {
  if [[ "${AMASTAN_SELFTEST_SYSTEMD_ALLOW_LAB:-0}" == "1" ]]; then
    return 0
  fi
  if [[ "${EUID:-0}" -eq 0 ]] && systemctl is-enabled swg-recover-appliance.service &>/dev/null; then
    echo "REFUSED: swg-recover-appliance is enabled — this is the lab appliance profile." >&2
    echo "Self-test systemd install is for test VMs only (e.g. amastan-lite-01)." >&2
    echo "On the lab, set AMASTAN_SELFTEST_SYSTEMD_ALLOW_LAB=1 only when the founder approves." >&2
    exit 2
  fi
  if [[ "${AMASTAN_TEST_VM:-0}" == "1" ]]; then
    return 0
  fi
  if [[ -f /etc/amastan/test-vm ]]; then
    return 0
  fi
  local hn
  hn="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)"
  case "${hn}" in
    amastan-lite-*|amastan-standard-*|amastan-ha-test-* ) return 0 ;;
  esac
  if [[ "${DRY_RUN}" == "1" ]]; then
    return 0
  fi
  echo "REFUSED: not a designated test VM (hostname=${hn})." >&2
  echo "Set AMASTAN_TEST_VM=1 for an intentional test-VM install, or create /etc/amastan/test-vm." >&2
  exit 2
}

refuse_lab_appliance

if [[ "${EUID:-0}" -ne 0 && "${DRY_RUN}" != "1" ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

if [[ ! -f "${ROOT}/config/systemd/amastan-selftest.service" ]]; then
  echo "ERROR: missing unit templates under ${ROOT}/config/systemd/" >&2
  exit 1
fi

install_unit() {
  local src_name="$1"
  local dst="${SYSTEMD_UNIT_DIR}/${src_name}"
  sed \
    -e "s|User=swg|User=${SWG_USER}|g" \
    -e "s|Group=swg|Group=${SWG_USER}|g" \
    -e "s|WorkingDirectory=/home/swg/swg-project|WorkingDirectory=${PROJECT}|g" \
    -e "s|Environment=HOME=/home/swg|Environment=HOME=${SWG_HOME:-/home/swg}|g" \
    -e "s|Environment=AMASTAN_ROOT=/home/swg/swg-project|Environment=AMASTAN_ROOT=${PROJECT}|g" \
    -e "s|ExecStartPre=-/home/swg/swg-project/scripts/appliance/wait-ready-m2.sh|ExecStartPre=-${WAIT_READY}|g" \
    -e "s|ExecStart=/usr/local/bin/amastan|ExecStart=${AMASTAN_BIN}|g" \
    "${ROOT}/config/systemd/${src_name}" >"${dst}"
  chmod 0644 "${dst}"
}

find_prebuilt_amastan() {
  local c
  for c in \
    "${AMASTAN_PREBUILT:-}" \
    "${ROOT}/appliance-cli/amastan" \
    "${ROOT}/bin/amastan" \
    ; do
    if [[ -n "${c}" && -f "${c}" ]]; then
      echo "${c}"
      return 0
    fi
  done
  return 1
}

ensure_amastan_binary() {
  if [[ -x "${AMASTAN_BIN}" ]]; then
    return 0
  fi
  if [[ "${DRY_RUN}" == "1" ]]; then
    if [[ -x "${AMASTAN_BIN}" ]]; then
      return 0
    fi
    echo "DRY_RUN: ${AMASTAN_BIN} must exist and be executable" >&2
    exit 1
  fi
  local prebuilt
  if prebuilt="$(find_prebuilt_amastan)"; then
    install -d -m 0755 "$(dirname "${AMASTAN_BIN}")"
    install -m 0755 "${prebuilt}" "${AMASTAN_BIN}"
    echo "Installed prebuilt amastan from ${prebuilt} → ${AMASTAN_BIN}" >&2
    return 0
  fi
  echo "ERROR: ${AMASTAN_BIN} is missing." >&2
  echo "Place a prebuilt binary at appliance-cli/amastan, bin/amastan, or set AMASTAN_PREBUILT." >&2
  echo "This installer does not compile Go as root." >&2
  exit 1
}

install_tmpfiles() {
  local src="${ROOT}/config/tmpfiles.d/amastan-ai-swg-run.conf"
  local dst="${TMPFILES_DIR}/amastan-ai-swg-run.conf"
  if [[ ! -f "${src}" ]]; then
    echo "ERROR: missing ${src}" >&2
    exit 1
  fi
  if [[ "${DRY_RUN}" == "1" ]]; then
    install -d -m 0755 "$(dirname "${dst}")"
    install -m 0644 "${src}" "${dst}"
    return 0
  fi
  install -m 0644 "${src}" "${dst}"
  systemd-tmpfiles --create "${dst}" 2>/dev/null || systemd-tmpfiles --create 2>/dev/null || true
}

mkdir -p "${SYSTEMD_UNIT_DIR}"
ensure_amastan_binary
install_tmpfiles

for u in amastan-selftest.service amastan-selftest.timer amastan-selftest.path; do
  install_unit "${u}"
done

if [[ "${DRY_RUN}" == "1" ]]; then
  echo "DRY_RUN: installed unit files under ${SYSTEMD_UNIT_DIR} (no systemctl)."
  exit 0
fi

systemctl daemon-reload
systemctl enable amastan-selftest.timer
systemctl enable amastan-selftest.path
systemctl start amastan-selftest.path || {
  echo "WARN: amastan-selftest.path failed to start — check journalctl -u amastan-selftest.path" >&2
}
systemctl start amastan-selftest.timer || {
  echo "WARN: amastan-selftest.timer failed to start — check journalctl -u amastan-selftest.timer" >&2
}
echo "Installed amastan-selftest.{service,timer,path} under ${SYSTEMD_UNIT_DIR}"
echo "Did not enable amastan-selftest.service (started by timer, path, or stack only)."
systemctl is-enabled amastan-selftest.timer amastan-selftest.path || true

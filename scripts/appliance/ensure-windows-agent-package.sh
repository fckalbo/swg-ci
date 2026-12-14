#!/usr/bin/env bash
# Ensure dist/SWG-Agent-Windows exists for sidecar admin download (lab appliance).
# Aligns SystemsAgent build names (swg-agent*.exe) with legacy Install-SWG-Agent.bat
# expectations (SWG-Agent*.exe) by dual-shipping both when source uses SystemsAgent names.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG="${ROOT}/dist/SWG-Agent-Windows"
LAB_SHARE="${SWG_LAB_SHARE_AGENT:-${HOME}/swg-lab-share/SWG-Agent-Windows}"
SYSTEMS_WINDOWS="${SWG_AGENT_WINDOWS_SRC:-}"
# Common SystemsAgent layout on builder hosts / synced trees
CANDIDATE_SYSTEMS=(
  "${SYSTEMS_WINDOWS}"
  "${SWG_SYSTEMSAGENT_DIST:-}/SWG-Agent-windows"
  "${SWG_SYSTEMSAGENT_DIST:-}/SWG-Agent-Windows"
  "${HOME}/SystemsAgent/dist/SWG-Agent-windows"
  "${HOME}/SystemsAgent/dist/SWG-Agent-Windows"
  "${ROOT}/../SystemsAgent/dist/SWG-Agent-windows"
  "${ROOT}/../SystemsAgent/dist/SWG-Agent-Windows"
)
REQUIRED=(SWG-Agent.exe SWG-Agent-Service.exe SWG-Agent-CLI.exe Install-SWG-Agent.bat Setup-SWG-Agent.bat SWG-Agent-Common.ps1 ca.crt)

package_ready() {
  [[ -d "${PKG}" ]] || return 1
  local f
  for f in "${REQUIRED[@]}"; do
    [[ -f "${PKG}/${f}" ]] || return 1
  done
  return 0
}

# Map SystemsAgent binary names → legacy names expected by Install-SWG-Agent.bat.
# Keeps SystemsAgent names alongside (dual-ship). Never deletes install scripts.
align_systemsagent_names() {
  local dir="$1"
  [[ -d "${dir}" ]] || return 0

  # Tray is SWG-Agent.exe. Service is SWG-Agent-Service.exe. Never alias them.
  if [[ -f "${dir}/swg-agent-tray.exe" ]]; then
    cp -f "${dir}/swg-agent-tray.exe" "${dir}/SWG-Agent.exe"
  fi
  if [[ -f "${dir}/swg-agent.exe" ]]; then
    cp -f "${dir}/swg-agent.exe" "${dir}/SWG-Agent-Service.exe"
  fi
  if [[ -f "${dir}/swg-agent-cli.exe" ]]; then
    cp -f "${dir}/swg-agent-cli.exe" "${dir}/SWG-Agent-CLI.exe"
  fi
  if [[ -f "${dir}/SWG-Agent-Service.exe" && ! -f "${dir}/swg-agent.exe" ]]; then
    cp -f "${dir}/SWG-Agent-Service.exe" "${dir}/swg-agent.exe"
  fi
  if [[ -f "${dir}/SWG-Agent-CLI.exe" && ! -f "${dir}/swg-agent-cli.exe" ]]; then
    cp -f "${dir}/SWG-Agent-CLI.exe" "${dir}/swg-agent-cli.exe"
  fi
  if [[ -f "${dir}/SWG-Agent.exe" && ! -f "${dir}/swg-agent-tray.exe" ]]; then
    cp -f "${dir}/SWG-Agent.exe" "${dir}/swg-agent-tray.exe"
  fi

  # Ensure install/enroll scripts remain present (never wipe working legacy tooling).
  for f in Install-SWG-Agent.bat Install-SWG-Agent.ps1 Enroll-SWG-Agent.bat Enroll-SWG-Agent.ps1 \
           Setup-SWG-Agent.bat Setup-SWG-Agent.ps1 Uninstall-SWG-Agent.bat Uninstall-SWG-Agent.ps1 \
           SWG-Agent-Common.ps1 Apply-SWG-Lab-Proxy.ps1 SWG-Agent.cmd Fix-SWG-Lab-Now.bat Start-SWG-Tray.bat; do
    if [[ -f "${ROOT}/scripts/pilot/${f}" ]]; then
      cp -f "${ROOT}/scripts/pilot/${f}" "${dir}/${f}"
    fi
  done
  if [[ ! -f "${dir}/ca.crt" && -f "${ROOT}/certs/ca.crt" ]]; then
    cp -f "${ROOT}/certs/ca.crt" "${dir}/ca.crt"
  fi
  if [[ ! -f "${dir}/SWG-Agent.cmd" && -f "${ROOT}/scripts/pilot/SWG-Agent.cmd" ]]; then
    cp -f "${ROOT}/scripts/pilot/SWG-Agent.cmd" "${dir}/SWG-Agent.cmd"
  fi
}

# Live MITM CA + enroll/PAC docs must match DATA .79, not a stale SystemsAgent copy.
refresh_lab_trust_and_docs() {
  local dir="$1"
  [[ -d "${dir}" ]] || return 0
  if [[ -f "${ROOT}/certs/ca.crt" ]]; then
    cp -f "${ROOT}/certs/ca.crt" "${dir}/ca.crt"
    echo "    refreshed packaged ca.crt from ${ROOT}/certs/ca.crt"
  fi
  local f
  for f in Enroll-SWG-Agent.bat Enroll-SWG-Agent.ps1 Apply-SWG-Lab-Proxy.ps1 \
           Install-SWG-Agent.ps1 Install-SWG-Agent.bat Setup-SWG-Agent.ps1 Setup-SWG-Agent.bat \
           Uninstall-SWG-Agent.ps1 Uninstall-SWG-Agent.bat SWG-Agent-Common.ps1 SWG-Agent.cmd \
           Fix-SWG-Lab-Now.bat Start-SWG-Tray.bat; do
    if [[ -f "${ROOT}/scripts/pilot/${f}" ]]; then
      cp -f "${ROOT}/scripts/pilot/${f}" "${dir}/${f}"
    fi
  done
  if [[ -f "${ROOT}/scripts/pilot/SWG-Agent-Windows-README.txt" ]]; then
    cp -f "${ROOT}/scripts/pilot/SWG-Agent-Windows-README.txt" "${dir}/README.txt"
  fi
}

find_systems_src() {
  local d
  for d in "${CANDIDATE_SYSTEMS[@]}"; do
    [[ -n "${d}" && -d "${d}" ]] || continue
    if [[ -f "${d}/swg-agent.exe" || -f "${d}/swg-agent-tray.exe" || -f "${d}/SWG-Agent.exe" ]]; then
      echo "${d}"
      return 0
    fi
  done
  return 1
}

merge_from_src() {
  local src="$1"
  echo "    merging SystemsAgent/Windows source: ${src}"
  mkdir -p "${PKG}"
  # Copy binaries + any accompanying files; do not --delete (preserve install scripts).
  rsync -a --exclude '.git' "${src}/" "${PKG}/"
  align_systemsagent_names "${PKG}"
}

# Always attempt alignment on existing package (idempotent dual-ship refresh).
if [[ -d "${PKG}" ]]; then
  align_systemsagent_names "${PKG}"
fi

if package_ready; then
  # Do not merge SystemsAgent over a complete technician package — that can
  # overwrite SWG-Agent.exe (tray) with an older binary.
  align_systemsagent_names "${PKG}"
  refresh_lab_trust_and_docs "${PKG}"
  echo "==> Windows agent package OK (${PKG})"
  ls -1 "${PKG}" | head -40
  exit 0
fi

echo "==> Windows agent package missing or incomplete — populating ${PKG}"
mkdir -p "${PKG}"

if src="$(find_systems_src)"; then
  merge_from_src "${src}"
elif [[ -d "${LAB_SHARE}" ]] && [[ -f "${LAB_SHARE}/SWG-Agent.exe" || -f "${LAB_SHARE}/swg-agent.exe" ]]; then
  echo "    copying from lab share: ${LAB_SHARE}"
  rsync -a "${LAB_SHARE}/" "${PKG}/"
  align_systemsagent_names "${PKG}"
elif command -v go >/dev/null 2>&1 || [[ -f "${ROOT}/bin/SWG-Agent.exe" ]]; then
  chmod +x "${ROOT}/scripts/pilot/package-swg-agent-windows.sh"
  "${ROOT}/scripts/pilot/package-swg-agent-windows.sh"
  align_systemsagent_names "${PKG}"
else
  echo "ERROR: no Windows agent package and cannot build (no SystemsAgent/lab share, no Go, no bin/SWG-Agent.exe)" >&2
  exit 1
fi

if ! package_ready; then
  echo "ERROR: Windows agent package still incomplete after populate step" >&2
  ls -la "${PKG}" 2>/dev/null || true
  exit 1
fi

refresh_lab_trust_and_docs "${PKG}"
echo "==> Windows agent package ready ($(ls -1 "${PKG}" | wc -l) files)"
ls -1 "${PKG}" | head -40

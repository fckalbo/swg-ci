#!/usr/bin/env bash
# Ensure Windows + Linux + macOS agent package dirs for sidecar admin download.
# Windows: delegates to ensure-windows-agent-package.sh
# Linux/Darwin: copy from SWG_AGENT_*_SRC or SystemsAgent dist if present.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

chmod +x "${ROOT}/scripts/appliance/ensure-windows-agent-package.sh"
"${ROOT}/scripts/appliance/ensure-windows-agent-package.sh"

ensure_posix() {
  local os_name="$1"
  local pkg="${ROOT}/dist/SWG-Agent-${os_name}"
  local src_env="SWG_AGENT_${os_name^^}_SRC"
  # bash ${os_name^^} needs bash 4+; fall back:
  case "$os_name" in
    linux) src_env=SWG_AGENT_LINUX_SRC ;;
    darwin) src_env=SWG_AGENT_DARWIN_SRC ;;
  esac
  local src="${!src_env:-}"
  local systems="${SWG_SYSTEMSAGENT_DIST:-${HOME}/SystemsAgent/dist/SWG-Agent-${os_name}}"
  local lab_share="${SWG_LAB_SHARE_AGENT:-${HOME}/swg-lab-share}/SWG-Agent-${os_name}"

  mkdir -p "${pkg}"
  if [[ -n "${src}" && -d "${src}" ]]; then
    rsync -a --delete "${src}/" "${pkg}/"
  elif [[ -d "${systems}" ]]; then
    rsync -a "${systems}/" "${pkg}/"
  elif [[ -d "${lab_share}" ]]; then
    rsync -a "${lab_share}/" "${pkg}/"
  fi

  if [[ -f "${pkg}/swg-agent" || -f "${pkg}/SWG-Agent" ]]; then
    echo "==> ${os_name} agent package OK (${pkg})"
  else
    echo "WARN: ${os_name} agent package incomplete at ${pkg} (admin download will report unavailable)" >&2
    ls -la "${pkg}" 2>/dev/null || true
  fi
}

ensure_posix linux
ensure_posix darwin

echo "==> Endpoint agent package dirs under ${ROOT}/dist:"
ls -la "${ROOT}/dist" 2>/dev/null || true

# shellcheck shell=bash
# Shared SWG Agent package version resolution (F-117).
# Source from package-swg-agent-windows.sh / tests. Does not require a Go build.
#
# resolve_swg_agent_version ROOT
#   Sets SWG_AGENT_VERSION from (in order): existing non-empty SWG_AGENT_VERSION,
#   else the one-line contents of ROOT/pilot-connector/VERSION.
#   SWG_AGENT_LAB=1 stamps "<base>-lab" (no double suffix).
#   A shipped package (SWG_AGENT_LAB unset/≠1) refuses empty, non-dotted-digits,
#   or a value ending in "-lab".

resolve_swg_agent_version() {
  local root="${1:?resolve_swg_agent_version: ROOT required}"
  local version_file="${root}/pilot-connector/VERSION"
  local base=""

  if [[ -n "${SWG_AGENT_VERSION:-}" ]]; then
    base="${SWG_AGENT_VERSION}"
  elif [[ -f "${version_file}" ]]; then
    base="$(tr -d '[:space:]' <"${version_file}")"
  else
    base=""
  fi

  if [[ "${SWG_AGENT_LAB:-}" == "1" ]]; then
    if [[ -z "${base}" ]]; then
      echo "ERROR: SWG_AGENT_LAB=1 but agent version is empty (set SWG_AGENT_VERSION or ${version_file})" >&2
      return 1
    fi
    if [[ "${base}" == *-lab ]]; then
      SWG_AGENT_VERSION="${base}"
    else
      SWG_AGENT_VERSION="${base}-lab"
    fi
    return 0
  fi

  # Shipped package: refuse empty, not dotted digits, or -lab suffix.
  if [[ -z "${base}" ]]; then
    echo "ERROR: shipped SWG agent version is empty (set SWG_AGENT_VERSION or ${version_file})" >&2
    return 1
  fi
  if [[ "${base}" == *-lab ]]; then
    echo "ERROR: shipped SWG agent version must not end in -lab (got ${base}; use SWG_AGENT_LAB=1 for lab packages)" >&2
    return 1
  fi
  if [[ ! "${base}" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
    echo "ERROR: shipped SWG agent version must be dotted digits (got ${base})" >&2
    return 1
  fi
  SWG_AGENT_VERSION="${base}"
  return 0
}

# Base (no -lab) from the VERSION file only — for MSI ProductVersion etc.
swg_agent_version_file_base() {
  local root="${1:?swg_agent_version_file_base: ROOT required}"
  local version_file="${root}/pilot-connector/VERSION"
  if [[ ! -f "${version_file}" ]]; then
    echo "ERROR: missing ${version_file}" >&2
    return 1
  fi
  tr -d '[:space:]' <"${version_file}"
}

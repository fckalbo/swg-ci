#!/usr/bin/env bash
# Shared SWG_SSO_ENABLED reader: after trimming whitespace, only exact "1" is on.
# Everything else (empty, 0, true, yes, on, other text) is off.
# shellcheck shell=bash

amastan_sso_enabled_trim() {
  local v="${1-}"
  # Trim leading/trailing whitespace (no newlines in product values).
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  printf '%s' "$v"
}

# Returns 0 (true) when on, 1 (false) when off.
amastan_sso_enabled_is_on() {
  local v
  v="$(amastan_sso_enabled_trim "${1-}")"
  [[ $v == 1 ]]
}

# Returns 0 when the trimmed value is neither empty, 0, nor 1 (unknown → treated as off).
amastan_sso_enabled_is_unknown() {
  local v
  v="$(amastan_sso_enabled_trim "${1-}")"
  case "$v" in
    '' | 0 | 1) return 1 ;;
    *) return 0 ;;
  esac
}

# amastan_sso_enabled_from_dotenv FILE
# Prints the value of SWG_SSO_ENABLED in a stack .env, read the way everything else reads that
# file (compose, the Go parser, the sidecar through compose): the LAST line that sets the key
# wins; blanks around the line, the key and the value are ignored ("SWG_SSO_ENABLED =1" sets
# it); comment lines do not count; one matching pair of surrounding quotes is removed.
# Returns 0 when the key is present (even with an empty value: present and off), 1 when the
# file or the key is absent (nothing is printed).
amastan_sso_enabled_from_dotenv() {
  local file="${1-}" line key value found=1 out=""
  [[ -f $file ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    line="$(amastan_sso_enabled_trim "$line")"
    [[ -n $line && $line != \#* && $line == *=* ]] || continue
    key="$(amastan_sso_enabled_trim "${line%%=*}")"
    [[ $key == SWG_SSO_ENABLED ]] || continue
    value="$(amastan_sso_enabled_trim "${line#*=}")"
    if ((${#value} >= 2)); then
      case "$value" in
        \"*\" | \'*\') value="${value:1:${#value}-2}" ;;
      esac
    fi
    out="$value"
    found=0
  done <"$file"
  ((found == 0)) || return 1
  printf '%s' "$out"
}

# amastan_sso_enabled_resolve DOTENV
# The one way to get the switch: the process environment when SWG_SSO_ENABLED is set there
# (runtime.env on an appliance), else the stack .env. Sets AMASTAN_SSO_RAW (trimmed value, ""
# when absent) and AMASTAN_SSO_PRESENT (1 when the key was found in either place, else 0).
amastan_sso_enabled_resolve() {
  local dotenv="${1-}" v
  AMASTAN_SSO_RAW=""
  AMASTAN_SSO_PRESENT=0
  if [[ -n ${SWG_SSO_ENABLED+x} ]]; then
    AMASTAN_SSO_RAW="$(amastan_sso_enabled_trim "$SWG_SSO_ENABLED")"
    AMASTAN_SSO_PRESENT=1
  elif v="$(amastan_sso_enabled_from_dotenv "$dotenv")"; then
    AMASTAN_SSO_RAW="$(amastan_sso_enabled_trim "$v")"
    AMASTAN_SSO_PRESENT=1
  fi
}

# amastan_sso_enabled_reserve_state   (after amastan_sso_enabled_resolve)
# Prints "off" or "on" for callers that size memory (the gateway reserve of
# config/packs/gateway-reserve.json). "off" only when the switch is present and is not
# exactly 1; a switch nobody set counts as "on", the larger reserve: never too little.
amastan_sso_enabled_reserve_state() {
  if [[ ${AMASTAN_SSO_PRESENT:-0} == 1 ]] && ! amastan_sso_enabled_is_on "${AMASTAN_SSO_RAW-}"; then
    printf 'off'
  else
    printf 'on'
  fi
}

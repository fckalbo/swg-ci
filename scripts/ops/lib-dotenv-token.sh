# shellcheck shell=bash
# A secret in the stack .env, for the ensure-*-token scripts: read it, check it and write it
# without ever handing it to another program.
#
# Arguments and environments of processes can be read by other users of the host (ps,
# /proc/<pid>/cmdline, /proc/<pid>/environ). The first versions of those scripts replaced the
# token with `sed 's/^KEY=.*/KEY=<token>/'`: the token was an argument of sed. Everything here
# uses bash builtins only (read, printf, [[ ]]) on the script's own variables, and nothing is
# exported. The only programs that see a token are the ones that create it (openssl / python3,
# on their standard output).
#
# Sourced. Results come back in DOTENV_* variables, not on standard output.

# Sets DOTENV_TRIMMED to $1 without leading and trailing blanks.
_dotenv_trim() {
  DOTENV_TRIMMED="$1"
  DOTENV_TRIMMED="${DOTENV_TRIMMED#"${DOTENV_TRIMMED%%[![:space:]]*}"}"
  DOTENV_TRIMMED="${DOTENV_TRIMMED%"${DOTENV_TRIMMED##*[![:space:]]}"}"
}

# dotenv_is_key_line KEY LINE — true when LINE sets KEY, read the way stack-prepare
# (prep_write_service_secrets) and Setup read the stack .env: blanks around the line, the key
# and the value are ignored, comment lines are skipped. Sets DOTENV_LINE_VALUE to the value
# with one matching pair of surrounding quotes removed.
dotenv_is_key_line() {
  local wanted="$1" line key value
  _dotenv_trim "$2"
  line="${DOTENV_TRIMMED}"
  [[ -n "${line}" && "${line}" != \#* && "${line}" == *=* ]] || return 1
  _dotenv_trim "${line%%=*}"
  key="${DOTENV_TRIMMED}"
  [[ "${key}" == "${wanted}" ]] || return 1
  _dotenv_trim "${line#*=}"
  value="${DOTENV_TRIMMED}"
  if ((${#value} >= 2)); then
    case "${value}" in
      \"*\" | \'*\') value="${value:1:${#value}-2}" ;;
    esac
  fi
  DOTENV_LINE_VALUE="${value}"
  return 0
}

# dotenv_read KEY FILE — sets DOTENV_VALUE to the value of KEY in FILE (the last line wins),
# or to nothing when the file or the key is missing.
dotenv_read() {
  local key="$1" file="$2" line
  DOTENV_VALUE=""
  [[ -f "${file}" ]] || return 0
  while IFS= read -r line || [[ -n "${line}" ]]; do
    if dotenv_is_key_line "${key}" "${line}"; then
      DOTENV_VALUE="${DOTENV_LINE_VALUE}"
    fi
  done <"${file}"
}

# dotenv_token_is_strong VALUE MIN_LEN [PLACEHOLDER...] — false for an empty or short value, a
# "__..." template and the well-known placeholders (plus the ones given).
dotenv_token_is_strong() {
  local token="${1:-}" min="${2:?min length}" lower placeholder
  shift 2
  token="${token//[[:space:]]/}"
  [[ -n "${token}" ]] || return 1
  [[ "${#token}" -ge "${min}" ]] || return 1
  [[ "${token}" != __* ]] || return 1
  lower="${token,,}"
  for placeholder in change-me changeme replace-me "$@"; do
    [[ "${lower}" != "${placeholder}" ]] || return 1
  done
  return 0
}

# dotenv_env_line WHO KEY VALUE — sets DOTENV_ENV_LINE to "KEY=value" as compose must read it
# back from an env file: the rule of prep_write_service_secrets (lib-stack-prepare.sh) and of
# the Go writer. Bare when the value is made of characters compose never interprets,
# single-quoted otherwise (compose keeps a single-quoted value literally: no "$" interpolation,
# no " #" comment). A value that cannot be single-quoted is refused; the message (prefixed
# with WHO) names the key, never the value.
dotenv_env_line() {
  local who="$1" key="$2" value="$3"
  local LC_ALL=C
  if [[ "${value}" == *"'"* || "${value}" == *$'\n'* || "${value}" == *$'\r'* ]]; then
    echo "${who}: the value of ${key} contains a single quote or a line break; it cannot be written to an env file" >&2
    return 1
  fi
  if [[ "${value}" =~ ^[A-Za-z0-9_./:@%+=,-]*$ ]]; then
    DOTENV_ENV_LINE="${key}=${value}"
  else
    DOTENV_ENV_LINE="${key}='${value}'"
  fi
}

# dotenv_write WHO KEY FILE VALUE — puts KEY=VALUE in FILE: every line that sets the key is
# replaced in place, or one line is added. The new content goes to a 0600 temporary file
# beside FILE that is renamed over it. FILE ends up mode 600.
dotenv_write() {
  local who="$1" key="$2" file="$3" value="$4" tmp line replaced=0
  dotenv_env_line "${who}" "${key}" "${value}"
  tmp="$(mktemp "${file}.tmp.XXXXXX")"
  chmod 600 "${tmp}"
  {
    if [[ -f "${file}" ]]; then
      while IFS= read -r line || [[ -n "${line}" ]]; do
        if dotenv_is_key_line "${key}" "${line}"; then
          printf '%s\n' "${DOTENV_ENV_LINE}"
          replaced=1
        else
          printf '%s\n' "${line}"
        fi
      done <"${file}"
    fi
    if [[ "${replaced}" == 0 ]]; then
      printf '%s\n' "${DOTENV_ENV_LINE}"
    fi
  } >"${tmp}"
  mv -f "${tmp}" "${file}"
  chmod 600 "${file}"
}

# dotenv_new_token — sets DOTENV_NEW_TOKEN to 64 random hex characters.
dotenv_new_token() {
  if command -v openssl >/dev/null 2>&1; then
    DOTENV_NEW_TOKEN="$(openssl rand -hex 32)"
  else
    DOTENV_NEW_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  fi
}

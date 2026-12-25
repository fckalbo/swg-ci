#!/usr/bin/env bash
# Shared helpers for runtime.env (doc 24 §A3 reboot must-fix).
# Deploy writes the file; recover and amastan-stack.service source it.
#
# Values are written with printf '%q' so `source` does not execute compose argv
# or break on spaces / < > / $. Mode is always 600 (holds MAIL_ENGINE_TOKEN etc).
#
# Path: prefer /etc/amastan/runtime.env when writable; else
# ${ROOT}/config/dynamic/runtime.env (gitignored via config/dynamic/*.env).
# Never interactive sudo (ForceCommand lab deploy cannot prompt).

# Repo root for fallback path (caller may already set ROOT).
: "${ROOT:=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

# W9-SEC1 R2 (RULING (CTO) W9-SEC1 R1): AMASTAN_RUNTIME_ENV_FORCE (amastan-test-env-vars.list) is
# honoured only under a valid disposable-VM marker (W9-1's switch: the helper from the fixed install
# root, else this library's own tree); otherwise it is ignored, and named on stderr.
_AMASTAN_RTENV_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
rtenv_test_gated_path() { # VAR FIXED
  local helper
  [[ -n ${!1:-} && ${!1} != "$2" ]] || { printf '%s' "$2"; return 0; }
  for helper in /opt/amastan/scripts/productization/amastan-test-env.sh \
    "${_AMASTAN_RTENV_LIB_DIR}/../productization/amastan-test-env.sh"; do
    if [[ -f $helper ]]; then
      # shellcheck source=scripts/productization/amastan-test-env.sh
      (source "$helper" && amastan_test_gated_path "$1" "$2" lib-runtime-env)
      return
    fi
  done
  printf 'lib-runtime-env: %s from the environment ignored (no test-env helper): using %s\n' "$1" "$2" >&2
  printf '%s' "$2"
}

amastan_runtime_env_fallback() {
  printf '%s' "${ROOT}/config/dynamic/runtime.env"
}

# Public env keys only — line-at-a-time; never source files that may hold secrets.
amastan_public_env_files() {
  local root="${REMOTE_DIR:-${ROOT}}" forced
  forced=$(rtenv_test_gated_path AMASTAN_RUNTIME_ENV_FORCE "")
  printf '%s\n' \
    "${root}/.env" \
    "${forced:-/etc/amastan/runtime.env}" \
    "${root}/config/dynamic/runtime.env"
}

amastan_read_public_env_key() {
  local key="${1:?key}"
  local value="${!key:-}"
  local file file_value
  while IFS= read -r file; do
    [[ -z "${value}" ]] || break
    [[ -f "${file}" ]] || continue
    file_value="$(sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*//p" "${file}" | tail -1)"
    file_value="${file_value%%#*}"
    file_value="$(printf '%s' "${file_value}" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    file_value="${file_value#\"}"
    file_value="${file_value%\"}"
    file_value="${file_value#\'}"
    file_value="${file_value%\'}"
    [[ -n "${file_value}" ]] && value="${file_value}"
  done < <(amastan_public_env_files)
  printf '%s' "${value}"
}

# Read only the public mode setting; do not source .env or runtime.env here because they can contain
# credentials. Explicit process environment wins, then .env, then the saved runtime value.
amastan_admin_ui_scheme() {
  local value
  value="$(amastan_read_public_env_key ADMIN_UI_SCHEME)"
  if [[ -z "${value}" ]]; then
    value="$(amastan_read_public_env_key AMASTAN_ADMIN_UI_SCHEME_DEFAULT)"
  fi
  if [[ -z "${value}" ]]; then
    value="${AMASTAN_ADMIN_UI_SCHEME_DEFAULT:-https}"
  fi
  case "${value}" in
    http|https) printf '%s' "${value}" ;;
    *)
      echo "ERROR: ADMIN_UI_SCHEME must be http or https (got ${value})" >&2
      return 2
      ;;
  esac
}

# Value to persist: process env, else the existing dest file, else https.
# Never overwrite a saved http just because the greenfield default changed.
amastan_admin_ui_scheme_for_write() {
  local dest="${1:-}"
  local value="${ADMIN_UI_SCHEME:-}"
  local file_value=""
  if [[ -z "${value}" && -n "${dest}" && -f "${dest}" ]]; then
    file_value="$(sed -n 's/^[[:space:]]*ADMIN_UI_SCHEME[[:space:]]*=[[:space:]]*//p' "${dest}" | tail -1)"
    file_value="${file_value%%#*}"
    file_value="$(printf '%s' "${file_value}" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    file_value="${file_value#\"}"
    file_value="${file_value%\"}"
    file_value="${file_value#\'}"
    file_value="${file_value%\'}"
    value="${file_value}"
  fi
  if [[ -z "${value}" ]]; then
    value="https"
  fi
  case "${value}" in
    http|https) printf '%s' "${value}" ;;
    *)
      echo "ERROR: ADMIN_UI_SCHEME must be http or https (got ${value})" >&2
      return 2
      ;;
  esac
}

# Lab/dev: export AMASTAN_PRODUCT_IMAGE_TAG for compose (matches build-images.sh --ref).
amastan_resolve_lab_product_image_tag() {
  if [[ -n "${AMASTAN_PRODUCT_IMAGE_TAG:-}" ]]; then
    printf '%s' "${AMASTAN_PRODUCT_IMAGE_TAG}"
    return 0
  fi
  local root="${REMOTE_DIR:-${ROOT}}"
  git -C "${root}" rev-parse HEAD 2>/dev/null || {
    echo "ERROR: AMASTAN_PRODUCT_IMAGE_TAG unset and git rev-parse HEAD failed under ${root}" >&2
    return 2
  }
}

amastan_ensure_lab_product_image_tag() {
  local tag
  tag="$(amastan_resolve_lab_product_image_tag)" || return $?
  export AMASTAN_PRODUCT_IMAGE_TAG="${tag}"
}

amastan_require_local_amastan_product_images() {
  local tag="${AMASTAN_PRODUCT_IMAGE_TAG:?AMASTAN_PRODUCT_IMAGE_TAG required}"
  local missing=() img
  for img in \
    "amastan/sidecar:${tag}" \
    "amastan/admin-ui:${tag}" \
    "amastan/ai-lite:${tag}" \
    "amastan/cert-rotator:${tag}"; do
    if ! docker image inspect "${img}" >/dev/null 2>&1; then
      missing+=("${img}")
    fi
  done
  if ((${#missing[@]} > 0)); then
    echo "ERROR: missing local amastan product images for tag ${tag}" >&2
    echo "       Run: scripts/release/build-images.sh --ref ${tag}" >&2
    printf '       missing: %s\n' "${missing[@]}" >&2
    return 1
  fi
}

# HTTPS overlay; the base argv remains canonical for HTTP installs.
amastan_compose_for_admin_ui_scheme() {
  local compose="${1:?compose argv}"
  local scheme="${2:?ADMIN_UI_SCHEME}"
  if [[ "${scheme}" == "https" && "${compose}" != *"compose/admin-ui-https.yml"* ]]; then
    compose+=" -f compose/admin-ui-https.yml"
  fi
  printf '%s' "${compose}"
}

# Resolve dest path. Sets AMASTAN_RUNTIME_ENV. Prefer existing file if set/forced.
amastan_resolve_runtime_env_path() {
  local forced
  forced=$(rtenv_test_gated_path AMASTAN_RUNTIME_ENV_FORCE "")
  if [[ -n "${forced}" ]]; then
    AMASTAN_RUNTIME_ENV="${forced}"
    return 0
  fi
  local preferred="/etc/amastan/runtime.env"
  local fallback
  fallback="$(amastan_runtime_env_fallback)"
  # Prefer preferred when the file already exists (recover after deploy).
  if [[ -f "${preferred}" ]]; then
    AMASTAN_RUNTIME_ENV="${preferred}"
    return 0
  fi
  if [[ -f "${fallback}" ]]; then
    AMASTAN_RUNTIME_ENV="${fallback}"
    return 0
  fi
  # Choose write target: preferred if dir creatable without interactive sudo.
  if [[ -d /etc/amastan && -w /etc/amastan ]]; then
    AMASTAN_RUNTIME_ENV="${preferred}"
    return 0
  fi
  if [[ ! -d /etc/amastan ]]; then
    if [[ "$(id -u)" -eq 0 ]]; then
      mkdir -p /etc/amastan
      AMASTAN_RUNTIME_ENV="${preferred}"
      return 0
    elif sudo -n mkdir -p /etc/amastan 2>/dev/null; then
      AMASTAN_RUNTIME_ENV="${preferred}"
      return 0
    fi
  fi
  AMASTAN_RUNTIME_ENV="${fallback}"
}

# Ensure parent dir exists for dest; never interactive sudo.
amastan_ensure_runtime_env_dir() {
  local dest="${1:?}"
  local dir
  dir="$(dirname "${dest}")"
  [[ -d "${dir}" && -w "${dir}" ]] && return 0
  if [[ "$(id -u)" -eq 0 ]]; then
    mkdir -p "${dir}"
    return 0
  fi
  if [[ "${dir}" == /etc/amastan ]]; then
    sudo -n mkdir -p "${dir}" 2>/dev/null && return 0
    return 1
  fi
  mkdir -p "${dir}"
}

# Write KEY=value lines with shell-safe quoting.
# Args: layout  compose_argv_string
amastan_write_runtime_env() {
  local layout="${1:?layout}"
  local compose_cmd="${2:?compose_cmd}"
  # W9-1e: the mgmt-egress overlay is decided at every start (deploy prep or stack-up's own
  # verify --baseline), never stored: every pair naming it is dropped here, and the
  # AMASTAN_MGMT_EGRESS switch is never written below.
  local -a _rt_words=() _rt_kept=()
  local _rt_i=0
  read -r -a _rt_words <<<"${compose_cmd}"
  while ((_rt_i < ${#_rt_words[@]})); do
    if [[ ${_rt_words[_rt_i]} == -f || ${_rt_words[_rt_i]} == --file ]] &&
      [[ ${_rt_words[_rt_i + 1]:-} == *mgmt-egress* ]]; then
      _rt_i=$((_rt_i + 2))
      continue
    fi
    if [[ ${_rt_words[_rt_i]} != *mgmt-egress* ]]; then
      _rt_kept+=("${_rt_words[_rt_i]}")
    fi
    _rt_i=$((_rt_i + 1))
  done
  compose_cmd="${_rt_kept[*]}"
  amastan_resolve_runtime_env_path
  local dest="${AMASTAN_RUNTIME_ENV}"
  if ! amastan_ensure_runtime_env_dir "${dest}"; then
    # Preferred /etc path failed under ForceCommand — fall back.
    dest="$(amastan_runtime_env_fallback)"
    AMASTAN_RUNTIME_ENV="${dest}"
    amastan_ensure_runtime_env_dir "${dest}" || {
      echo "ERROR: cannot create runtime.env directory for ${dest}" >&2
      return 1
    }
  fi

  local tmp scheme_out
  scheme_out="$(amastan_admin_ui_scheme_for_write "${dest}")" || return $?
  tmp="$(mktemp)"
  {
    echo "# Generated by deploy-appliance — do not edit by hand"
    echo "# Reboot recover and amastan-stack.service must source this file."
    printf 'SWG_LAYOUT=%q\n' "${layout}"
    if [[ -n "${SWG_MODULES_ENABLED:-}" ]]; then
      printf 'SWG_MODULES_ENABLED=%q\n' "${SWG_MODULES_ENABLED}"
    fi
    printf 'SWG_COMPOSE_CMD=%q\n' "${compose_cmd}"
    printf 'MAIL_ENGINE_URL=%q\n' "${MAIL_ENGINE_URL-}"
    printf 'MAIL_ENGINE_TOKEN=%q\n' "${MAIL_ENGINE_TOKEN-}"
    printf 'ALERT_WEBHOOK_URL=%q\n' "${ALERT_WEBHOOK_URL-}"
    printf 'MAIL_BOOTSTRAP_SMTP_HOST=%q\n' "${MAIL_BOOTSTRAP_SMTP_HOST-}"
    printf 'MAIL_BOOTSTRAP_SMTP_PORT=%q\n' "${MAIL_BOOTSTRAP_SMTP_PORT-}"
    printf 'MAIL_BOOTSTRAP_SMTP_FROM=%q\n' "${MAIL_BOOTSTRAP_SMTP_FROM-}"
    printf 'MAIL_BOOTSTRAP_SMTP_STARTTLS=%q\n' "${MAIL_BOOTSTRAP_SMTP_STARTTLS-}"
    printf 'EMAIL_CLASSIFY_BEARER=%q\n' "${EMAIL_CLASSIFY_BEARER-}"
    printf 'SWG_ML_DISABLED=%q\n' "${SWG_ML_DISABLED-}"
    printf 'SWG_MGMT_IP=%q\n' "${SWG_MGMT_IP-}"
    printf 'SWG_DATA_IP=%q\n' "${SWG_DATA_IP-}"
    printf 'ADMIN_UI_SCHEME=%q\n' "${scheme_out}"
    printf 'SWG_ADMIN_FQDN=%q\n' "${SWG_ADMIN_FQDN-}"
    printf 'ADMIN_UI_HTTP_HATCH_UNTIL=%q\n' "${ADMIN_UI_HTTP_HATCH_UNTIL-}"
  } >"${tmp}"


  if [[ -w "$(dirname "${dest}")" ]] || [[ "$(id -u)" -eq 0 ]]; then
    mv -f "${tmp}" "${dest}"
    chmod 600 "${dest}" || true
  elif sudo -n mv -f "${tmp}" "${dest}" 2>/dev/null; then
    sudo -n chmod 600 "${dest}" 2>/dev/null || true
  else
    # Last resort: write to fallback without sudo.
    dest="$(amastan_runtime_env_fallback)"
    AMASTAN_RUNTIME_ENV="${dest}"
    mkdir -p "$(dirname "${dest}")"
    mv -f "${tmp}" "${dest}"
    chmod 600 "${dest}" || true
  fi
  echo "OK: wrote ${dest} (layout=${layout}, mode=$(stat -c '%a' "${dest}" 2>/dev/null || echo '?'))"
}

# Source runtime.env into the current shell. Returns 1 if missing.
amastan_load_runtime_env() {
  amastan_resolve_runtime_env_path
  local dest="${AMASTAN_RUNTIME_ENV}"
  # If preferred missing but fallback exists, use fallback.
  if [[ ! -f "${dest}" ]]; then
    local fb
    fb="$(amastan_runtime_env_fallback)"
    if [[ -f "${fb}" ]]; then
      dest="${fb}"
      AMASTAN_RUNTIME_ENV="${fb}"
    else
      echo "WARN: runtime.env missing (${dest} and ${fb}) — recover cannot restore MAIL_ENGINE_URL / compose argv" >&2
      return 1
    fi
  fi
  set -a
  # shellcheck disable=SC1090
  source "${dest}"
  set +a
  return 0
}

# Expand SWG_COMPOSE_CMD into AMASTAN_COMPOSE array (word-split after %q restore).
amastan_compose_from_runtime() {
  amastan_load_runtime_env || return 1
  # shellcheck disable=SC2206
  AMASTAN_COMPOSE=( ${SWG_COMPOSE_CMD} )
  export AMASTAN_COMPOSE
}

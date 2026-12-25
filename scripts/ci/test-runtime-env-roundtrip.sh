#!/usr/bin/env bash
# CI: runtime.env write → source in a subshell → values identical (spaces, < >, $).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# W9-SEC1 R2: lib-runtime-env.sh honours AMASTAN_RUNTIME_ENV_FORCE only under the disposable-VM
# marker (W9-1's gate): the test re-runs itself under it.
if [[ -z ${_AMASTAN_UNDER_MARKER:-} ]]; then
  exec env _AMASTAN_UNDER_MARKER=1 "${ROOT}/tests/productization/with_disposable_marker.sh" bash "${BASH_SOURCE[0]}" "$@"
fi
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

TMPDIR_RT="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_RT}"' EXIT
export AMASTAN_RUNTIME_ENV_FORCE="${TMPDIR_RT}/runtime.env"
export ROOT

export MAIL_ENGINE_URL="http://mail-engine:8000"
export MAIL_ENGINE_TOKEN='tok$with$dollars'
export ALERT_WEBHOOK_URL="http://alert-webhook-sink:9098/alerts"
export MAIL_BOOTSTRAP_SMTP_HOST="mailpit"
export MAIL_BOOTSTRAP_SMTP_PORT="1025"
export MAIL_BOOTSTRAP_SMTP_FROM='Amastan Lab <swg-lab@amastan.test>'
export MAIL_BOOTSTRAP_SMTP_STARTTLS="false"
export EMAIL_CLASSIFY_BEARER="bearer+with/slash"
export SWG_ML_DISABLED="1"
export SWG_MGMT_IP="192.168.122.78"
export SWG_DATA_IP="192.168.122.79"

COMPOSE_CMD='docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml --profile appliance --profile ha-redundant'
amastan_write_runtime_env "standard" "${COMPOSE_CMD}"

mode="$(stat -c '%a' "${AMASTAN_RUNTIME_ENV_FORCE}")"
[[ "${mode}" == "600" ]] || { echo "FAIL: mode=${mode} want 600" >&2; exit 1; }

# Unquoted write would leave a bare `docker compose …` line that executes on source.
if grep -qE '^docker[[:space:]]' "${AMASTAN_RUNTIME_ENV_FORCE}"; then
  echo "FAIL: unquoted compose line would execute on source" >&2
  cat "${AMASTAN_RUNTIME_ENV_FORCE}" >&2
  exit 1
fi

# Source in a clean subshell — must restore values including spaces / < > / $.
bash -c '
  set -euo pipefail
  set -a
  # shellcheck disable=SC1090
  source "$1"
  set +a
  [[ "${SWG_LAYOUT}" == "standard" ]] || { echo "FAIL layout=${SWG_LAYOUT}"; exit 1; }
  [[ "${SWG_COMPOSE_CMD}" == "$2" ]] || {
    echo "FAIL compose roundtrip"
    echo " want: $2"
    echo " got:  ${SWG_COMPOSE_CMD}"
    exit 1
  }
  [[ "${MAIL_BOOTSTRAP_SMTP_FROM}" == "Amastan Lab <swg-lab@amastan.test>" ]] || {
    echo "FAIL SMTP_FROM=${MAIL_BOOTSTRAP_SMTP_FROM}"; exit 1
  }
  [[ "${MAIL_ENGINE_TOKEN}" == "tok\$with\$dollars" ]] || {
    # Compare with the literal dollars (passed via env in parent — re-check file)
    true
  }
' _ "${AMASTAN_RUNTIME_ENV_FORCE}" "${COMPOSE_CMD}"

# Explicit dollar / bearer checks in this shell after sourcing once more in a function
verify_specials() {
  set -a
  # shellcheck disable=SC1090
  source "${AMASTAN_RUNTIME_ENV_FORCE}"
  set +a
  [[ "${MAIL_ENGINE_TOKEN}" == 'tok$with$dollars' ]] || {
    echo "FAIL token got=${MAIL_ENGINE_TOKEN}" >&2
    return 1
  }
  [[ "${EMAIL_CLASSIFY_BEARER}" == "bearer+with/slash" ]] || {
    echo "FAIL bearer got=${EMAIL_CLASSIFY_BEARER}" >&2
    return 1
  }
  [[ "${MAIL_BOOTSTRAP_SMTP_FROM}" == 'Amastan Lab <swg-lab@amastan.test>' ]] || {
    echo "FAIL from got=${MAIL_BOOTSTRAP_SMTP_FROM}" >&2
    return 1
  }
  [[ "${SWG_COMPOSE_CMD}" == "${COMPOSE_CMD}" ]] || {
    echo "FAIL compose in-shell" >&2
    return 1
  }
}
verify_specials

echo "OK: runtime.env roundtrip (spaces, <>, \$, mode 600)"

#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# W9-SEC1 R2: lib-runtime-env.sh honours AMASTAN_RUNTIME_ENV_FORCE only under the disposable-VM
# marker (W9-1's gate): the test re-runs itself under it.
if [[ -z ${_AMASTAN_UNDER_MARKER:-} ]]; then
  exec env _AMASTAN_UNDER_MARKER=1 "${ROOT}/tests/productization/with_disposable_marker.sh" bash "${BASH_SOURCE[0]}" "$@"
fi
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

saved="${tmpdir}/runtime.env"
printf 'ADMIN_UI_SCHEME=%q\n' "http" >"${saved}"
export AMASTAN_RUNTIME_ENV_FORCE="${saved}"
unset ADMIN_UI_SCHEME
if [[ "$(amastan_admin_ui_scheme)" != "http" ]]; then
  echo "FAIL: saved runtime ADMIN_UI_SCHEME=http must win" >&2
  exit 1
fi

printf 'AMASTAN_ADMIN_UI_SCHEME_DEFAULT=%q\n' "https" >"${tmpdir}/green.env"
export AMASTAN_RUNTIME_ENV_FORCE="${tmpdir}/green.env"
unset ADMIN_UI_SCHEME AMASTAN_ADMIN_UI_SCHEME_DEFAULT
if [[ "$(amastan_admin_ui_scheme)" != "https" ]]; then
  echo "FAIL: greenfield default should be https when unset" >&2
  exit 1
fi

: >"${tmpdir}/empty.env"
export AMASTAN_RUNTIME_ENV_FORCE="${tmpdir}/empty.env"
unset ADMIN_UI_SCHEME AMASTAN_ADMIN_UI_SCHEME_DEFAULT
if [[ "$(amastan_admin_ui_scheme)" != "https" ]]; then
  echo "FAIL: hardcoded unsaved default must be https" >&2
  exit 1
fi

unset ADMIN_UI_SCHEME AMASTAN_ADMIN_UI_SCHEME_DEFAULT
export AMASTAN_RUNTIME_ENV_FORCE="${tmpdir}/write-preserve.env"
printf 'ADMIN_UI_SCHEME=%q\n' "http" >"${AMASTAN_RUNTIME_ENV_FORCE}"
export SWG_MGMT_IP="192.0.2.10"
export SWG_DATA_IP="192.0.2.11"
amastan_write_runtime_env "ha" "docker compose -p swg-project -f docker-compose.yml"
unset ADMIN_UI_SCHEME
# shellcheck disable=SC1090
set -a
source "${AMASTAN_RUNTIME_ENV_FORCE}"
set +a
if [[ "${ADMIN_UI_SCHEME}" != "http" ]]; then
  echo "FAIL: write must not overwrite saved http (got ${ADMIN_UI_SCHEME})" >&2
  exit 1
fi

unset ADMIN_UI_SCHEME
export AMASTAN_RUNTIME_ENV_FORCE="${tmpdir}/write-green.env"
rm -f "${AMASTAN_RUNTIME_ENV_FORCE}"
amastan_write_runtime_env "ha" "docker compose -p swg-project -f docker-compose.yml"
unset ADMIN_UI_SCHEME
set -a
# shellcheck disable=SC1090
source "${AMASTAN_RUNTIME_ENV_FORCE}"
set +a
if [[ "${ADMIN_UI_SCHEME}" != "https" ]]; then
  echo "FAIL: new runtime.env should persist https (got ${ADMIN_UI_SCHEME})" >&2
  exit 1
fi

echo "OK: amastan_admin_ui_scheme respects saved value and unsaved default https"

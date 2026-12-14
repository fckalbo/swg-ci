#!/usr/bin/env bash
# Compose config matrix for module layouts (doc 24 §B). Requires docker compose.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
chmod +x scripts/appliance/deploy-appliance.sh scripts/appliance/lib-modules.sh scripts/appliance/resolve_modules.py

ENV_FILE="$(mktemp)"
DOTENV_CREATED=0
cleanup() {
  rm -f "${ENV_FILE}"
  if [[ "${DOTENV_CREATED}" == "1" ]]; then
    rm -f "${ROOT}/.env"
  fi
}
trap cleanup EXIT

if [[ ! -f "${ROOT}/.env" ]]; then
  : >"${ROOT}/.env"
  DOTENV_CREATED=1
fi

cat >"${ENV_FILE}" <<'ENVEOF'
ADMIN_DEV_PASSWORD=ci-placeholder
ADMIN_PASSWORD_HASH=$$2b$$12$$ciplaceholderhashnotforproduction00000000000000000000
REDIS_PASSWORD=ci-redis
MONGODB_ROOT_USER=ci
MONGODB_ROOT_PASSWORD=ci-redis
KEYCLOAK_ADMIN_USER=ci
KEYCLOAK_ADMIN_PASSWORD=ci-redis
MINIO_ROOT_USER=ci
MINIO_ROOT_PASSWORD=ci-redis
MONGODB_URI=mongodb://ci:ci-redis@mongo-rs-0:27017/?authSource=admin
GF_SECURITY_ADMIN_PASSWORD=ci-grafana
DLP_ENGINE_INTERNAL_TOKEN=ci-placeholder-not-a-real-secret-0123456789
SWG_MGMT_IP=127.0.0.50
SWG_DATA_IP=127.0.0.51
AMASTAN_PRODUCT_IMAGE_TAG=ci-fixture
ENVEOF

# Goblin (mod-rbi) compose needs its own fixture values (same source as
# scripts/goblin/test-compose-locks.sh). Exported, so they win over ENV_FILE.
GOB_FIXTURE="${ROOT}/config/fixtures/compose-locks.env"
if [[ -f "${GOB_FIXTURE}" && -f "${ROOT}/scripts/goblin/render-appliance-env.sh" ]]; then
  GOB_TMP="$(mktemp -d)"
  trap 'cleanup; rm -rf "${GOB_TMP}"' EXIT
  set -a
  # shellcheck disable=SC1090
  source "${GOB_FIXTURE}"
  set +a
  bash scripts/goblin/render-appliance-env.sh --fixture --out "${GOB_TMP}" >/dev/null
  set -a
  # shellcheck disable=SC1090
  source "${GOB_FIXTURE}"
  # shellcheck disable=SC1090
  source "${GOB_TMP}/appliance.env"
  set +a
  export GOBLIN_ENV_FILE="${GOB_TMP}/appliance.env"
fi

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "FAIL: docker compose required for this fixture" >&2
  exit 1
fi

compose_cmd_with_env() {
  local raw="${1:?}"
  # Inject --env-file once after `docker compose`.
  if [[ "${raw}" == docker\ compose* ]]; then
    printf 'docker compose --env-file %q %s' "${ENV_FILE}" "${raw#docker compose }"
  else
    printf '%s' "${raw}"
  fi
}

assert_sidecar_a_env() {
  local layout="${1:?}"
  local modules="${2:-}"
  local label="${3:?}"
  local cmd="${4:?}"
  # shellcheck disable=SC2086
  ${cmd} config --format json | python3 -c "
import json,sys
cfg=json.load(sys.stdin)
svc=cfg.get('services',{}).get('sidecar-a',{})
env=svc.get('environment') or {}
flat={}
if isinstance(env, dict):
    flat=env
else:
    for e in env:
        if isinstance(e,str) and '=' in e:
            k,v=e.split('=',1); flat[k]=v
        elif isinstance(e,dict):
            flat.update(e)
assert flat.get('SWG_LAYOUT')=='${layout}', flat
assert 'SWG_MODULES_ENABLED' in flat, flat
op='${modules}'
if op in ('', 'defaults'):
    assert (flat.get('SWG_MODULES_ENABLED') or '') == '', flat
else:
    assert flat.get('SWG_MODULES_ENABLED'), flat
ports=str(cfg)
if '0.0.0.0:8010' in ports or '0.0.0.0:4443' in ports:
    raise SystemExit('FAIL: data-plane 0.0.0.0 bind in compose json')
print('OK sidecar-a env SWG_LAYOUT=%s SWG_MODULES_ENABLED=%r' % (flat.get('SWG_LAYOUT'), flat.get('SWG_MODULES_ENABLED')))
" || {
    echo "FAIL sidecar-a env ${label}" >&2
    return 1
  }
}

run_config() {
  local layout="${1:?}"
  local modules="${2:-}"
  local label="${layout}:${modules:-defaults}"
  export SWG_LAYOUT="${layout}"
  unset SWG_MODULES_ENABLED 2>/dev/null || true
  # shellcheck disable=SC1090
  eval "$(python3 scripts/appliance/resolve_modules.py --layout "${layout}" --modules "${modules}")"
  if [[ "${AMASTAN_MODULES_OPERATOR_NAMED:-0}" == "1" ]]; then
    export SWG_MODULES_ENABLED="${AMASTAN_MODULES_ENABLED:-}"
  else
    unset SWG_MODULES_ENABLED
  fi
  local cmd
  cmd="$(compose_cmd_with_env "$(./scripts/appliance/deploy-appliance.sh --layout "${layout}" --modules "${modules}" --print-compose | tr -d '\n')")"
  echo "==> config -q ${label}"
  # shellcheck disable=SC2086
  if ! ${cmd} config -q; then
    echo "FAIL config -q ${label}" >&2
    return 1
  fi
  assert_sidecar_a_env "${layout}" "${modules}" "${label}" "${cmd}"
  echo "OK: ${label} rc=0"
}

echo "==> port/bind sanity (base ha, no 0.0.0.0 data ports)"
export SWG_LAYOUT=ha
unset SWG_MODULES_ENABLED 2>/dev/null || true
BASE="$(compose_cmd_with_env "$(./scripts/appliance/deploy-appliance.sh --layout ha --print-compose | tr -d '\n')")"
# shellcheck disable=SC2086
if ${BASE} config 2>/dev/null | grep -qE '0\.0\.0\.0:(8010|4443)'; then
  echo "FAIL: found 0.0.0.0 data bind" >&2
  exit 1
fi
echo "OK: no 0.0.0.0:8010 or :4443 in base ha config render"

for layout in lite standard ha; do
  run_config "${layout}" ""
done
run_config ha "core"
run_config ha "core,dlp"
run_config standard "core"

echo "==> MAIL_ENGINE_URL reaches sidecar-a (S8 mail module signal)"
printf '\nMAIL_ENGINE_URL=http://mail-engine:8000\n' >>"${ENV_FILE}"
export SWG_LAYOUT=ha
unset SWG_MODULES_ENABLED 2>/dev/null || true
MAIL_CMD="$(compose_cmd_with_env "$(./scripts/appliance/deploy-appliance.sh --layout ha --print-compose | tr -d '\n')")"
# shellcheck disable=SC2086
if ! ${MAIL_CMD} config -q; then
  echo "FAIL config -q ha:mail-engine-url" >&2
  exit 1
fi
# shellcheck disable=SC2086
${MAIL_CMD} config --format json | python3 -c '
import json,sys
cfg=json.load(sys.stdin)
svc=cfg.get("services",{}).get("sidecar-a",{})
env=svc.get("environment") or {}
flat={}
if isinstance(env, dict):
    flat=env
else:
    for e in env:
        if isinstance(e,str) and "=" in e:
            k,v=e.split("=",1); flat[k]=v
        elif isinstance(e,dict):
            flat.update(e)
url=flat.get("MAIL_ENGINE_URL") or ""
assert url.rstrip("/") == "http://mail-engine:8000", flat
print("OK sidecar-a MAIL_ENGINE_URL=%r" % url)
'
echo "OK: ha:mail-engine-url rc=0"

echo "OK: compose modules matrix"

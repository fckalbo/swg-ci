#!/usr/bin/env bash
# Compose env for release export (matches stackenv: --env-file + project .env for env_file:).
set -euo pipefail

AMASTAN_EXPORT_ENV_STAGED=""
AMASTAN_EXPORT_ENV_FILE=""
AMASTAN_EXPORT_PROJECT_ROOT=""
AMASTAN_EXPORT_STAGING_DIR=""
AMASTAN_EXPORT_SOURCE_ROOT=""
AMASTAN_EXPORT_GOBLIN_DIR=""
AMASTAN_EXPORT_COMPOSE_CLEANUP_DONE=0
# The checkout this library belongs to (two levels up from scripts/release/).
AMASTAN_EXPORT_LIB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

amastan_export_compose_env_die() {
  printf 'lib-export-compose-env: %s\n' "$*" >&2
  exit 1
}

# Write a single-quoted .env (D-12 stackenv rules) — never expand $ in values.
# The placeholder values come from the tree being rendered when it carries the fixture, else
# from this library's own checkout: the tree the image ships (--compose-root on the unpacked
# source archive) has the compose files but not config/fixtures/.
amastan_export_write_dotenv() {
  local dest=${1:?} git_ref=${2:?}
  local fixture="${AMASTAN_EXPORT_PROJECT_ROOT:-}/config/fixtures/compose-locks.env"
  [[ -f $fixture ]] || fixture="$AMASTAN_EXPORT_LIB_ROOT/config/fixtures/compose-locks.env"
  [[ -f $fixture ]] || amastan_export_compose_env_die "missing fixture: $fixture"
  : >"$dest"
  grep -v '^#' "$fixture" | grep -v '^[[:space:]]*$' >>"$dest"
  {
    printf "AMASTAN_PRODUCT_IMAGE_TAG=%s\n" "$git_ref"
    printf "MAIL_ENGINE_TOKEN=%s\n" "export-images-ci-placeholder-not-a-real-secret-0123456789"
    printf "SWG_APPLIANCE_MODE=1\n"
    printf "MONGODB_URI=%s\n" "mongodb://fixture:fixture-dummy-not-a-secret@mongo-rs-0:27017/?authSource=admin"
  } >>"$dest"
  if [[ -f ${AMASTAN_EXPORT_PROJECT_ROOT:-}/config/goblin/IMAGE ]]; then
    grep -v '^#' "${AMASTAN_EXPORT_PROJECT_ROOT}/config/goblin/IMAGE" | grep -v '^[[:space:]]*$' >>"$dest"
  fi
  amastan_export_append_goblin_fixture "$dest"
}

amastan_export_append_goblin_fixture() {
  local dest=${1:?}
  local root="${AMASTAN_EXPORT_PROJECT_ROOT:-}"
  local render="${root}/scripts/goblin/render-appliance-env.sh"
  [[ -f $render ]] || return 0
  if [[ -z $AMASTAN_EXPORT_GOBLIN_DIR ]]; then
    AMASTAN_EXPORT_GOBLIN_DIR=$(mktemp -d "${TMPDIR:-/tmp}/amastan-export-goblin.XXXXXX")
  fi
  local gtmp="$AMASTAN_EXPORT_GOBLIN_DIR"
  # shellcheck disable=SC1091
  set -a
  # shellcheck source=/dev/null
  source "$dest"
  export SWG_DATA_IP="${SWG_DATA_IP:-192.0.2.10}"
  export SWG_MGMT_IP="${SWG_MGMT_IP:-192.0.2.11}"
  set +a
  # No bytecode cache: the render imports scripts/goblin/*.py of the tree being rendered, and a
  # release render leaves nothing behind in it.
  if ! PYTHONDONTWRITEBYTECODE=1 bash "$render" --fixture --out "$gtmp" >/dev/null 2>&1; then
    amastan_export_compose_env_die "render-appliance-env --fixture failed"
  fi
  [[ -f $gtmp/appliance.env ]] || amastan_export_compose_env_die "missing goblin fixture appliance.env"
  grep -v '^#' "$gtmp/appliance.env" | grep -v '^[[:space:]]*$' >>"$dest"
  {
    printf "GOBLIN_ENV_FILE=%s\n" "$gtmp/appliance.env"
    if [[ -f $gtmp/turn.secret ]]; then
      printf "GOBLIN_TURN_SECRET_FILE_HOST=%s\n" "$gtmp/turn.secret"
    fi
    if [[ -f $gtmp/tls.crt ]]; then
      printf "GOBLIN_TLS_CERT_HOST=%s\n" "$gtmp/tls.crt"
    fi
    if [[ -f $gtmp/tls.key ]]; then
      printf "GOBLIN_TLS_KEY_HOST=%s\n" "$gtmp/tls.key"
    fi
    if [[ -d $gtmp/fw ]]; then
      printf "GOBLIN_FIREWALL_HOST_DIR_HOST=%s\n" "$gtmp/fw"
    fi
  } >>"$dest"
}

# Names of the per-service secrets files the compose files of a tree list as env_file
# (`./secrets/<name>.env`), one per line. Read from the compose files themselves (the top-level
# *.yml / *.yaml and everything under compose/), comment text excluded: a file added to a
# compose file is staged without anyone keeping a second list.
amastan_export_compose_secret_env_names() {
  local root=${1:?} f
  local files=()
  shopt -s nullglob
  for f in "$root"/*.yml "$root"/*.yaml; do
    [[ -f $f ]] && files+=("$f")
  done
  shopt -u nullglob
  if [[ -d $root/compose ]]; then
    while IFS= read -r -d '' f; do
      files+=("$f")
    done < <(find -L "$root/compose" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0)
  fi
  ((${#files[@]} > 0)) || return 0
  sed -e '/^[[:space:]]*#/d' -e 's/[[:space:]]#.*$//' "${files[@]}" |
    { grep -oE '(^|[^A-Za-z0-9_./-])(\./)?secrets/[A-Za-z0-9][A-Za-z0-9._-]*\.env' || true; } |
    sed -e 's#^.*secrets/##' | LC_ALL=C sort -u
}

# The staging tree's own secrets/ directory: an empty file (0600) for every per-service secrets
# file the compose files name. Compose refuses to render when a listed env_file is missing, and
# a clean checkout (or the tree the image ships) has none: stack-prepare / Setup write them on
# an appliance. Never a link to the checkout's secrets/: a release render must not depend on
# stub files a test left there, and on a lab box that directory holds the live secrets.
amastan_export_stage_secret_stubs() {
  local root=${1:?} staging=${2:?} name
  mkdir -m 0700 "$staging/secrets"
  while IFS= read -r name; do
    [[ -n $name ]] || continue
    (umask 077 && : >"$staging/secrets/$name")
    chmod 0600 "$staging/secrets/$name"
  done < <(amastan_export_compose_secret_env_names "$root")
}

# Symlink checkout into a temp compose project so export never writes <repo>/.env, and never
# reads or writes <repo>/secrets (see amastan_export_stage_secret_stubs).
amastan_export_make_compose_staging() {
  local root=${1:?}
  local staging base entry
  staging=$(mktemp -d "${TMPDIR:-/tmp}/amastan-export-compose.XXXXXX")
  shopt -s nullglob
  for entry in "$root"/*; do
    [[ -e $entry ]] || continue
    base=${entry##*/}
    [[ $base == .env || $base == secrets ]] && continue
    ln -s "$entry" "$staging/$base"
  done
  amastan_export_stage_secret_stubs "$root" "$staging"
  for entry in "$root"/.[!.]*; do
    [[ -e $entry ]] || continue
    base=${entry##*/}
    case "$base" in
      .env|.git) continue ;;
    esac
    ln -s "$entry" "$staging/$base"
  done
  shopt -u nullglob
  printf '%s\n' "$staging"
}

# Directory for `docker compose` (temp tree with fixture .env). Never the bare checkout.
amastan_export_compose_cwd() {
  if [[ -n ${AMASTAN_EXPORT_PROJECT_ROOT:-} ]]; then
    printf '%s\n' "$AMASTAN_EXPORT_PROJECT_ROOT"
  elif [[ -n ${AMASTAN_EXPORT_SOURCE_ROOT:-} ]]; then
    printf '%s\n' "$AMASTAN_EXPORT_SOURCE_ROOT"
  else
    return 1
  fi
}

# Prepare temp env + project .env under staging only. Call amastan_export_compose_env_cleanup on EXIT.
amastan_export_compose_env_begin() {
  local source_root=${1:?} git_ref=${2:?}
  AMASTAN_EXPORT_COMPOSE_CLEANUP_DONE=0
  AMASTAN_EXPORT_SOURCE_ROOT="$source_root"
  AMASTAN_EXPORT_STAGING_DIR=$(amastan_export_make_compose_staging "$source_root")
  AMASTAN_EXPORT_PROJECT_ROOT="$AMASTAN_EXPORT_STAGING_DIR"
  AMASTAN_EXPORT_ENV_FILE=$(mktemp "${TMPDIR:-/tmp}/amastan-export-env.XXXXXX")
  amastan_export_write_dotenv "$AMASTAN_EXPORT_ENV_FILE" "$git_ref"
  AMASTAN_EXPORT_ENV_STAGED="$AMASTAN_EXPORT_ENV_FILE"
  cp -f "$AMASTAN_EXPORT_ENV_FILE" "${AMASTAN_EXPORT_STAGING_DIR}/.env"
  chmod 0644 "${AMASTAN_EXPORT_STAGING_DIR}/.env" 2>/dev/null || true
}

amastan_export_compose_env_cleanup() {
  if [[ -n ${AMASTAN_EXPORT_ENV_FILE:-} ]]; then
    rm -f "$AMASTAN_EXPORT_ENV_FILE"
    AMASTAN_EXPORT_ENV_FILE=""
  fi
  if [[ -n ${AMASTAN_EXPORT_GOBLIN_DIR:-} ]]; then
    rm -rf "$AMASTAN_EXPORT_GOBLIN_DIR"
    AMASTAN_EXPORT_GOBLIN_DIR=""
  fi
  if [[ -n ${AMASTAN_EXPORT_STAGING_DIR:-} ]]; then
    rm -rf "$AMASTAN_EXPORT_STAGING_DIR"
    AMASTAN_EXPORT_STAGING_DIR=""
  fi
  AMASTAN_EXPORT_PROJECT_ROOT=""
  AMASTAN_EXPORT_ENV_STAGED=""
  AMASTAN_EXPORT_SOURCE_ROOT=""
  AMASTAN_EXPORT_COMPOSE_CLEANUP_DONE=1
}

# Idempotent cleanup for chained EXIT traps (export-images also tears down temps).
amastan_export_compose_env_cleanup_once() {
  [[ ${AMASTAN_EXPORT_COMPOSE_CLEANUP_DONE:-0} -eq 1 ]] && return 0
  [[ -z ${AMASTAN_EXPORT_ENV_STAGED:-}${AMASTAN_EXPORT_STAGING_DIR:-} ]] && return 0
  amastan_export_compose_env_cleanup
}

# The compose argv of the release path: the Community argv (lib-community-compose.sh, sourced by
# the caller) with the `sso` profile, always. The image must carry every image the product can
# start: an appliance may have no registry, and SSO can be turned on after Setup, so Keycloak,
# its PostgreSQL and the init job are exported, verified and pinned whatever SWG_SSO_ENABLED says
# on the build host. Only the release scripts use this; what a running appliance starts is still
# decided by the switch (amastan_community_compose_argv, amastan-stack-up).
amastan_export_release_compose_argv() {
  local base
  base=$(amastan_community_compose_argv) || return 1
  # One place for the profile, whether the build environment had the switch on or not: the argv
  # (and so everything printed from it) is the same in both cases.
  base=" $base "
  base=${base// --profile sso / }
  base=${base# }
  base=${base% }
  printf '%s --profile sso' "$base"
}

# Insert --env-file after "docker compose" (same as scripts/ci/test-compose-modules-matrix.sh).
amastan_export_compose_cmd() {
  local raw=${1:?}
  if [[ $raw == docker\ compose* ]]; then
    printf 'docker compose --env-file %q %s' "$AMASTAN_EXPORT_ENV_STAGED" "${raw#docker compose }"
  else
    printf '%s' "$raw"
  fi
}
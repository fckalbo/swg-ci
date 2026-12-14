#!/usr/bin/env bash
# Verify every digest-pinned Community compose image + Goblin catalog copy exists in a registry.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_ROOT="${REPO_ROOT}"
VERIFY_CATALOG=1

vid_die() { printf 'verify-image-digests: %s\n' "$*" >&2; exit 1; }
die() { vid_die "$@"; }
log() { printf 'verify-image-digests: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: verify-image-digests.sh [--compose-root DIR] [--no-catalog]

Runs docker buildx imagetools inspect on each image@sha256 in the Community render
(with the sso profile: Keycloak, its PostgreSQL and the init job are always in the image),
digest-pinned values in config/sku/*.env (e.g. *_IMAGE=), and the pinned Goblin catalog.
Official images without a registry or namespace (mongo, redis, ...) are looked up as
docker.io/library/<name>. Every reference of the list is either resolved or named as
skipped (the amastan/* and goblin-control|runner build tags, which no registry has); a
lookup the registry refuses (not found, rate limit, no network) is an error with its message.
Exits 2 with "SKIP: docker not installed" when docker/buildx is unavailable (never a pass).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --compose-root) shift; COMPOSE_ROOT=${1:?}; shift ;;
    --no-catalog) VERIFY_CATALOG=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  printf 'verify-image-digests: SKIP: docker not installed\n' >&2
  exit 2
fi

if ! docker buildx version >/dev/null 2>&1; then
  printf 'verify-image-digests: SKIP: docker not installed (buildx missing)\n' >&2
  exit 2
fi

# shellcheck source=scripts/release/lib-community-compose.sh
export AMASTAN_COMMUNITY_SKU_FILE="$COMPOSE_ROOT/config/sku/community-standard.env"
source "$REPO_ROOT/scripts/release/lib-community-compose.sh"
# shellcheck source=scripts/release/lib-goblin-catalog.sh
source "$REPO_ROOT/scripts/release/lib-goblin-catalog.sh" || true
die() { vid_die "$@"; }
# shellcheck source=scripts/release/lib-image-pin-check.sh
source "$REPO_ROOT/scripts/release/lib-image-pin-check.sh"
# shellcheck source=scripts/release/lib-export-compose-env.sh
source "$REPO_ROOT/scripts/release/lib-export-compose-env.sh"

# Refuse local-dev in a release run (F-182): take the ref from git, else the product tag /
# export manifest written by the archive step.
if GIT_REF=$(git -C "$COMPOSE_ROOT" rev-parse HEAD 2>/dev/null); then
  :
elif [[ -n ${AMASTAN_PRODUCT_IMAGE_TAG:-} ]]; then
  GIT_REF=$AMASTAN_PRODUCT_IMAGE_TAG
elif [[ -n ${AMASTAN_EXPORT_GIT_REF:-} ]]; then
  GIT_REF=$AMASTAN_EXPORT_GIT_REF
elif [[ -n ${AMASTAN_EXPORT_MANIFEST:-} && -f ${AMASTAN_EXPORT_MANIFEST} ]]; then
  GIT_REF=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("git_ref") or "")' "$AMASTAN_EXPORT_MANIFEST")
  [[ -n $GIT_REF ]] || die "export manifest has no git_ref: $AMASTAN_EXPORT_MANIFEST"
else
  die "no git HEAD and no AMASTAN_PRODUCT_IMAGE_TAG / AMASTAN_EXPORT_GIT_REF / AMASTAN_EXPORT_MANIFEST (refusing local-dev)"
fi
[[ $GIT_REF != local-dev && $GIT_REF != unknown ]] || die "refusing image tag '$GIT_REF' in a release verify"
amastan_export_compose_env_begin "$COMPOSE_ROOT" "$GIT_REF"
trap 'amastan_export_compose_env_cleanup_once' EXIT

cmd=$(amastan_export_release_compose_argv)
wrapped=$(amastan_export_compose_cmd "$cmd")
# shellcheck disable=SC2086
json=$(cd "$(amastan_export_compose_cwd)" && eval "$wrapped config --format json") || die "docker compose config failed"

refs_file=$(mktemp)
# COMPOSE_ROOT was only on a command-prefix before; export so python sees it.
# AMASTAN_COMMUNITY_SKU_FILE is already exported above.
export COMPOSE_ROOT
export JSON_COMPOSE_CONFIG="$json"
python3 - <<'PY' >"$refs_file"
import glob
import json
import os
import re

doc = json.loads(os.environ["JSON_COMPOSE_CONFIG"])
compose_root = os.environ["COMPOSE_ROOT"]
sku_file = os.environ.get("AMASTAN_COMMUNITY_SKU_FILE", "")
seen = set()
digest_re = re.compile(r"@sha256:[a-f0-9]{64}$")

def emit(img: str) -> None:
    # Every reference goes to the list below, which decides and says what happens to it: a name
    # without "/" (mongo, redis, haproxy, python, postgres) is an image too, and used to be
    # dropped here without a word, like the amastan/* build tags.
    img = img.strip().strip("'\"")
    if not img or img in seen:
        return
    seen.add(img)
    print(img)

for _name in sorted((doc.get("services") or {})):
    emit((doc["services"][_name] or {}).get("image") or "")

# Images built here FROM a pinned upstream digest: the render names amastan/<name>:<sha> (skipped below as a
# local build), so verify the base it is built from (F-001: amastan/envoy is the pinned Envoy plus nftables).
for _df in ("Dockerfile.envoy",):
    with open(os.path.join(compose_root, _df), encoding="utf-8") as f:   # missing: fail, never a silent pass
        for raw in f:
            if raw.startswith("FROM "):
                emit(raw.split()[1])

# SKU env files: *_IMAGE= and any value ending in @sha256:…
sku_paths: list[str] = []
if sku_file and os.path.isfile(sku_file):
    sku_paths.append(sku_file)
for path in sorted(glob.glob(os.path.join(compose_root, "config/sku/*.env"))):
    if path not in sku_paths:
        sku_paths.append(path)
assign = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$")
for path in sku_paths:
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = assign.match(line)
            if not m:
                continue
            key, val = m.group(1), m.group(2).strip().strip("'\"")
            if key.endswith("_IMAGE") or digest_re.search(val):
                emit(val)

PY

if [[ $VERIFY_CATALOG -eq 1 ]]; then
  while IFS= read -r img; do
    [[ -n $img ]] || continue
    printf '%s\n' "$img"
  done < <(amastan_goblin_catalog_images) >>"$refs_file"
fi

sort -u -o "$refs_file" "$refs_file"

# docker.io/library/<name> for an official image written without registry or namespace.
# A host:port/repo pin has a slash before any tag; do not strip at the first colon (F-185).
registry_ref() {
  local ref=$1 name=${1%%@*}
  if [[ $name != */* ]]; then
    printf 'docker.io/library/%s' "$ref"
  else
    printf '%s' "$ref"
  fi
}

bad=0
total=0
resolved=0
skipped=0
while IFS= read -r ref; do
  [[ -n $ref ]] || continue
  if [[ "$ref" == amastan/* ]] || [[ "$ref" == goblin-control:* ]] || [[ "$ref" == goblin-runner:* ]]; then
    log "skip local build tag (not a registry manifest): $ref"
    skipped=$((skipped + 1))
    continue
  fi
  total=$((total + 1))
  if [[ "$ref" != *@sha256:* ]]; then
    log "UNRESOLVABLE (not digest-pinned): $ref"
    bad=1
    continue
  fi
  lookup=$(registry_ref "$ref")
  if err=$(docker buildx imagetools inspect "$lookup" 2>&1 >/dev/null); then
    log "ok $lookup"
    resolved=$((resolved + 1))
  else
    # The registry's own words: "not found", a rate limit and a network failure are different
    # problems, and none of them is a pass.
    log "FAILED $lookup: $(printf '%s' "$err" | tail -n 1)"
    bad=1
  fi
done <"$refs_file"
rm -f "$refs_file"

if [[ $bad -ne 0 ]]; then
  die "$resolved of $total images resolved: one or more pinned digests could not be resolved in the registry (see FAILED / UNRESOLVABLE above)"
fi
[[ $total -gt 0 ]] || die "no registry image in the render: nothing was verified"
log "all registry digests resolved: $resolved of $total images ($skipped local build tags skipped, named above)"
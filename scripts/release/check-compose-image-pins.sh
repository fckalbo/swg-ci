#!/usr/bin/env bash
# Fail when Community-rendered compose lists unpinned third-party images.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_ROOT="${1:-$REPO_ROOT}"
export AMASTAN_COMMUNITY_SKU_FILE="$COMPOSE_ROOT/config/sku/community.env"

die() { printf 'check-compose-image-pins: %s\n' "$*" >&2; exit 1; }
log() { printf 'check-compose-image-pins: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: check-compose-image-pins.sh [COMPOSE_ROOT]

Uses the Community SKU compose argv (lib-community-compose.sh) and docker compose config.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    *) break ;;
  esac
done

# shellcheck source=scripts/release/lib-community-compose.sh
source "$REPO_ROOT/scripts/release/lib-community-compose.sh"
# shellcheck source=scripts/release/lib-image-pin-check.sh
source "$REPO_ROOT/scripts/release/lib-image-pin-check.sh"
# shellcheck source=scripts/release/lib-export-compose-env.sh
source "$REPO_ROOT/scripts/release/lib-export-compose-env.sh"

if ! command -v docker >/dev/null 2>&1; then
  die "docker required"
fi

# F-182: without .git take the ref from the product tag / export manifest; never local-dev.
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
[[ $GIT_REF != local-dev && $GIT_REF != unknown ]] || die "refusing image tag '$GIT_REF' in a release pin check"
amastan_export_compose_env_begin "$COMPOSE_ROOT" "$GIT_REF"
trap 'amastan_export_compose_env_cleanup_once' EXIT

cmd=$(amastan_export_release_compose_argv)
wrapped=$(amastan_export_compose_cmd "$cmd")
# shellcheck disable=SC2086
json=$(cd "$(amastan_export_compose_cwd)" && eval "$wrapped config --format json") || die "docker compose config failed"

bad=0
while IFS=$'\t' read -r svc img; do
  [[ -n $svc && -n $img ]] || continue
  if amastan_image_is_pinned "$img"; then
    continue
  fi
  log "unpinned: service=$svc image=$img"
  bad=1
done < <(JSON_COMPOSE_CONFIG="$json" python3 - <<'PY'
import json, os, sys
doc = json.loads(os.environ["JSON_COMPOSE_CONFIG"])
for name, svc in sorted((doc.get("services") or {}).items()):
    img = svc.get("image")
    if img:
        print(f"{name}\t{img}")
PY
)

exit "$bad"
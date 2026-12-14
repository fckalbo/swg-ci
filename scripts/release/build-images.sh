#!/usr/bin/env bash
# Build amastan/* appliance images from a detached worktree at GIT_REF (full tree;
# appliance /opt/amastan tarballs use export-ignore; image builds need the full tree).
# Usage: build-images.sh --ref <sha> [--skip-goblin] [--only NAME]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GIT_REF=""
SKIP_GOBLIN=0
BUILD_ONLY=""
WORKDIR=""
WORKTREE=0

die() { printf 'build-images: %s\n' "$*" >&2; exit 1; }
log() { printf 'build-images: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: build-images.sh --ref GIT_SHA [--skip-goblin] [--only NAME]

Build and tag:
  amastan/sidecar:<sha>      (sidecar/Dockerfile, context .)
  amastan/cert-rotator:<sha> (Dockerfile.cert-rotator)
  amastan/admin-ui:<sha>     (admin-ui/Dockerfile.prod)
  amastan/ai-lite:<sha>      (ai-lite/Dockerfile)
  amastan/tls-bump:<sha>     (Dockerfile.tls-bump; HTTPS inspection terminator)
  amastan/envoy:<sha>        (Dockerfile.envoy; the pinned Envoy plus nftables, F-001 egress guard)
  amastan/ai-guard:<sha>     (ai-guard/Dockerfile; optional module image, not in the release export)
  goblin-control:<pin>       (vendored third_party/goblin; scripts/goblin/build-images.sh)
  goblin-runner:<pin>

Full build (no --only) fails unless every amastan/* and goblin-control|runner image
from the rendered Community compose exists locally after the build.

EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref) shift; GIT_REF=${1:?}; shift ;;
    --skip-goblin) SKIP_GOBLIN=1; shift ;;
    --only) shift; BUILD_ONLY=${1:?}; shift ;;
    --goblin-ref) shift; shift ;; # removed: vendored PIN only
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $GIT_REF ]] || die "--ref required"
command -v docker >/dev/null 2>&1 || die "docker required"
command -v git >/dev/null 2>&1 || die "git required"

git -C "$REPO_ROOT" cat-file -e "${GIT_REF}^{commit}" 2>/dev/null || die "unknown git ref: $GIT_REF"

cleanup() {
  if [[ $WORKTREE -eq 1 && -n $WORKDIR ]]; then
    git -C "$REPO_ROOT" worktree remove --force "$WORKDIR" 2>/dev/null || true
  elif [[ -n $WORKDIR && -d $WORKDIR ]]; then
    rm -rf "$WORKDIR"
  fi
}
trap cleanup EXIT

WORKDIR=$(mktemp -d)
log "worktree add --detach $GIT_REF -> $WORKDIR (ignore export-ignore for image builds)"
git -C "$REPO_ROOT" worktree add --detach "$WORKDIR" "$GIT_REF" >/dev/null
WORKTREE=1

LABEL_ARGS=(
  --label "org.opencontainers.image.revision=${GIT_REF}"
  --label "org.opencontainers.image.source=https://github.com/Kabdi-Kalboddine/swg-project-mirror"
)

build_one() {
  local name=$1 ctx=$2 df=$3 extra=()
  shift 3
  extra=("$@")
  local tag="amastan/${name}:${GIT_REF}"
  log "docker build $tag"
  # shellcheck disable=SC2086
  docker build "${LABEL_ARGS[@]}" -f "$WORKDIR/$df" "${extra[@]}" -t "$tag" "$WORKDIR/$ctx"
}

require_local_image() {
  local img=$1
  docker image inspect "$img" >/dev/null 2>&1 || \
    die "required image missing after build: $img (Community compose expects it; full build failed — use --only only for deliberate subsets)"
}

want() {
  [[ -z $BUILD_ONLY || "$BUILD_ONLY" == "$1" ]]
}

want_goblin() {
  [[ -z $BUILD_ONLY || "$BUILD_ONLY" == goblin-control || "$BUILD_ONLY" == goblin-runner || "$BUILD_ONLY" == goblin ]]
}

if want sidecar; then
  build_one sidecar . sidecar/Dockerfile
fi
if want cert-rotator; then
  build_one cert-rotator . Dockerfile.cert-rotator
fi
if want admin-ui; then
  [[ -f "$WORKDIR/admin-ui/Dockerfile.prod" ]] || \
    die "admin-ui/Dockerfile.prod missing in build tree at $GIT_REF"
  docker build "${LABEL_ARGS[@]}" \
    -f "$WORKDIR/admin-ui/Dockerfile.prod" \
    --build-arg "VITE_OIDC_AUTHORITY=http://127.0.0.1:8090/realms/ai-swg" \
    --build-arg "VITE_SWG_ENROLL_PORT=8010" \
    -t "amastan/admin-ui:${GIT_REF}" \
    "$WORKDIR/admin-ui"
fi
if want ai-lite; then
  build_one ai-lite ai-lite ai-lite/Dockerfile
fi
if want tls-bump; then
  build_one tls-bump . Dockerfile.tls-bump
fi
if want envoy; then
  build_one envoy . Dockerfile.envoy
fi
if want ai-guard; then
  build_one ai-guard . ai-guard/Dockerfile
fi

if [[ $SKIP_GOBLIN -eq 0 ]] && want_goblin; then
  log "Goblin: vendored build (third_party/goblin/PIN)"
  bash "$REPO_ROOT/scripts/goblin/build-images.sh"
fi

if [[ -z $BUILD_ONLY ]]; then
  log "verify required Community images exist locally"
  print_out=""
  if ! print_out=$(bash "$REPO_ROOT/scripts/release/export-images.sh" --ref "$GIT_REF" --print 2>/dev/null); then
    die "cannot render Community compose (export-images --print) for required-image check"
  fi
  declare -A seen=()
  while IFS=$'\t' read -r _svc img; do
    [[ -n $img ]] || continue
    case "$img" in
      amastan/*)
        [[ -n ${seen[$img]+x} ]] && continue
        seen[$img]=1
        require_local_image "$img"
        ;;
      goblin-control:*|goblin-runner:*)
        if [[ $SKIP_GOBLIN -eq 1 ]]; then
          continue
        fi
        [[ -n ${seen[$img]+x} ]] && continue
        seen[$img]=1
        require_local_image "$img"
        ;;
    esac
  done < <(printf '%s\n' "$print_out" | awk -F'\t' 'NF == 2 { print }')
fi

log "OK: built amastan/*:${GIT_REF}"
#!/usr/bin/env bash
# Bundle container images from a git ref (digest-pinned compose). No lab rsync.
# Usage: export-images.sh [--print|--dry-run|--list-unpinned] [--output DIR] [--ref GIT_REF]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT_DIR="${AMASTAN_IMAGE_EXPORT_DIR:-$REPO_ROOT/packaging/image/artifacts/images}"
GIT_REF=""
PRINT_ONLY=0
DRY_RUN=0
LIST_UNPINNED=0
ONLY_SERVICE=""

export_die() { printf 'export-images: %s\n' "$*" >&2; exit 1; }
die() { export_die "$@"; }
log() { printf 'export-images: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Usage: export-images.sh [--print|--dry-run|--list-unpinned] [--output DIR] [--ref GIT_REF]

Renders the Community (lite) compose layout via config/sku/community-standard.env
and deploy-appliance module resolution (no lab/archive overlays except ha-data.yml).

  --print           Print layout line, compose argv, and image list (fails if compose config fails).
  --list-unpinned   Print unpinned service/image pairs only (for pinning follow-up).
  --dry-run         Validate pinning and write manifest; do not pull/save.
  --output          Directory for *.tar.zst and manifest.json.

Also exports Goblin catalog browser images + TURN and goblin-control when configured.

OVA/VHDX: planned (slice 2.6).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --print) PRINT_ONLY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --list-unpinned) LIST_UNPINNED=1; shift ;;
    --output) shift; OUTPUT_DIR=${1:?}; shift ;;
    --ref) shift; GIT_REF=${1:?}; shift ;;
    --only) shift; ONLY_SERVICE=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

if [[ -z $GIT_REF ]]; then
  GIT_REF=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)
fi

# The appliance runs the free catalog (compose/packs/*-pack.yml mount it into
# goblin-runner): export only those browser images.
export AMASTAN_GOBLIN_EXPORT_CATALOG="${AMASTAN_GOBLIN_EXPORT_CATALOG:-$REPO_ROOT/config/packs/goblin-catalog-free.json}"
# shellcheck source=scripts/release/lib-community-compose.sh
source "$REPO_ROOT/scripts/release/lib-community-compose.sh"
# shellcheck source=scripts/release/lib-image-pin-check.sh
source "$REPO_ROOT/scripts/release/lib-image-pin-check.sh"
# shellcheck source=scripts/release/lib-goblin-catalog.sh
source "$REPO_ROOT/scripts/release/lib-goblin-catalog.sh"
die() { export_die "$@"; }
# shellcheck source=scripts/release/lib-export-compose-env.sh
source "$REPO_ROOT/scripts/release/lib-export-compose-env.sh"
# shellcheck source=scripts/release/lib-docker-image-bundle.sh
source "$REPO_ROOT/scripts/release/lib-docker-image-bundle.sh"

amastan_goblin_validate_pinned_catalog

EXPORT_COMPOSE_ENV_ACTIVE=0
IMAGE_LIST_FILE=""
COMPOSE_SVCS_FILE=""
UNIQUE_ROWS_FILE=""

cleanup_export_images_exit() {
  amastan_export_compose_env_cleanup_once
  rm -f "${IMAGE_LIST_FILE:-}" "${COMPOSE_SVCS_FILE:-}" "${UNIQUE_ROWS_FILE:-}"
}
trap cleanup_export_images_exit EXIT

amastan_export_ensure_compose_env() {
  [[ $EXPORT_COMPOSE_ENV_ACTIVE -eq 1 ]] && return 0
  amastan_export_compose_env_begin "$REPO_ROOT" "$GIT_REF"
  EXPORT_COMPOSE_ENV_ACTIVE=1
  log "compose env: ${AMASTAN_EXPORT_ENV_STAGED} (staging ${AMASTAN_EXPORT_STAGING_DIR})"
}

compose_argv() {
  local base extra="" g
  base=$(amastan_export_release_compose_argv)
  shopt -s nullglob
  for g in "$REPO_ROOT"/compose/goblin*.yml "$REPO_ROOT"/compose/fragments/goblin*.yml; do
    log "including Goblin compose fragment: ${g#$REPO_ROOT/}"
    extra+=" -f ${g#$REPO_ROOT/}"
  done
  shopt -u nullglob
  printf '%s%s' "$base" "$extra"
}

extract_images_json() {
  local cmd wrapped
  amastan_export_ensure_compose_env
  cmd=$(compose_argv)
  wrapped=$(amastan_export_compose_cmd "$cmd")
  # shellcheck disable=SC2086
  (cd "$(amastan_export_compose_cwd)" && eval "$wrapped config --format json")
}

list_image_refs() {
  local json_data
  json_data=$(extract_images_json) || {
    log "docker compose config failed (see above)"
    return 1
  }
  JSON_COMPOSE_CONFIG="$json_data" ONLY_SERVICE="${ONLY_SERVICE:-}" python3 - <<'PY'
import json, os, sys
raw = os.environ.get("JSON_COMPOSE_CONFIG", "")
only = (os.environ.get("ONLY_SERVICE") or "").strip()
if not raw.strip():
    sys.exit(1)
doc = json.loads(raw)
for name, svc in sorted((doc.get("services") or {}).items()):
    if only and name != only:
        continue
    img = svc.get("image")
    if img:
        print(f"{name}\t{img}")
PY
}

extra_catalog_images() {
  amastan_goblin_catalog_images
  if control=$(amastan_goblin_control_image 2>/dev/null) && [[ -n $control ]]; then
    printf '%s\n' "$control"
  fi
}

check_digests() {
  local bad=0 svc img
  while IFS=$'\t' read -r svc img; do
    [[ -n $svc ]] || continue
    if amastan_image_is_pinned "$img"; then
      continue
    fi
    printf 'export-images: unpinned image: service=%s image=%s\n' "$svc" "$img" >&2
    bad=1
  done < <(list_image_refs)
  return "$bad"
}

print_all_images() {
  if ! list_image_refs; then
    return 1
  fi
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    printf '%s\n' "$line"
  done < <(extra_catalog_images | while IFS= read -r img; do
    [[ -n $img ]] || continue
    name=${img%%@*}
    name=${name##*/}
    printf '%s\t%s\n' "$name" "$img"
  done)
  return 0
}

if [[ $PRINT_ONLY -eq 1 || $LIST_UNPINNED -eq 1 ]]; then
  amastan_community_layout_line
  echo "compose: $(compose_argv)"
  if command -v docker >/dev/null 2>&1; then
    amastan_export_ensure_compose_env
    print_all_images || die "docker compose config failed — cannot list service images"
  else
    log "docker not installed — image list omitted"
    # Still list Goblin catalog refs from fallback JSON (offline smoke).
    while IFS= read -r img; do
      [[ -n $img ]] || continue
      printf 'catalog\t%s\n' "$img"
    done < <(amastan_goblin_catalog_images 2>/dev/null || true)
  fi
  if [[ $LIST_UNPINNED -eq 1 ]] && command -v docker >/dev/null 2>&1; then
    amastan_export_ensure_compose_env
    while IFS=$'\t' read -r svc img; do
      [[ -n $svc ]] || continue
      amastan_image_is_pinned "$img" && continue
      printf '%s\t%s\n' "$svc" "$img"
    done < <(list_image_refs 2>/dev/null || true)
  fi
  exit 0
fi

command -v docker >/dev/null 2>&1 || die "docker required"
amastan_export_ensure_compose_env

if ! check_digests; then
  die "one or more compose images are not digest-pinned — pin with @sha256: (or amastan/*:<sha>) before release export"
fi

if ! "$REPO_ROOT/scripts/release/verify-image-digests.sh"; then
  die "one or more rendered images cannot be resolved in a registry — fix pins or remove services before export"
fi

mkdir -p "$OUTPUT_DIR"
MANIFEST="$OUTPUT_DIR/manifest.json"
LIB_BUNDLE="$REPO_ROOT/scripts/release/lib-export-image-bundle.py"

amastan_export_collect_pairs() {
  list_image_refs
  if [[ -z $ONLY_SERVICE ]]; then
    extra_catalog_images | while IFS= read -r img; do
      [[ -n $img ]] || continue
      id=${img%%@*}
      id=${id##*/}
      printf 'goblin-%s\t%s\n' "$id" "$img"
    done
    if control=$(amastan_goblin_control_image 2>/dev/null) && [[ -n $control ]]; then
      printf 'goblin-control\t%s\n' "$control"
    fi
  fi
}

IMAGE_LIST_FILE=$(mktemp)
COMPOSE_SVCS_FILE=$(mktemp)

amastan_export_collect_pairs >"$IMAGE_LIST_FILE"
list_image_refs | cut -f1 | sort -u >"$COMPOSE_SVCS_FILE"
COMPOSE_SERVICES=$(paste -sd, "$COMPOSE_SVCS_FILE")

UNIQUE_ROWS_FILE=$(mktemp)
COMPOSE_SERVICES="$COMPOSE_SERVICES" python3 "$LIB_BUNDLE" aggregate <"$IMAGE_LIST_FILE" >"$UNIQUE_ROWS_FILE"

MANIFEST_PATH="$MANIFEST" GIT_REF="$GIT_REF" UNIQUE_ROWS_FILE="$UNIQUE_ROWS_FILE" OUTPUT_DIR="$OUTPUT_DIR" python3 - <<'PY'
import datetime
import json
import os

with open(os.environ["UNIQUE_ROWS_FILE"]) as f:
    rows = json.load(f)
payload = {
    "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "git_ref": os.environ["GIT_REF"],
    "layout": "community-standard-lite",
    "bundle_format": 2,
    "image_count": len(rows),
    "images": rows,
}
with open(os.environ["MANIFEST_PATH"], "w") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
print(f"manifest: {os.environ['MANIFEST_PATH']} ({len(rows)} unique images)")
PY

if [[ $DRY_RUN -eq 1 ]]; then
  log "dry-run: digest check passed; manifest written"
  exit 0
fi

while IFS= read -r row; do
  [[ -n $row ]] || continue
  img=$(printf '%s' "$row" | python3 -c "import json,sys; print(json.loads(sys.stdin.read())['image'])")
  bundle=$(printf '%s' "$row" | python3 -c "import json,sys; print(json.loads(sys.stdin.read())['bundle'])")
  zpath="$OUTPUT_DIR/$bundle"
  if [[ -f $zpath ]]; then
    log "reuse $bundle"
    continue
  fi
  if [[ "$img" == amastan/* || "$img" == goblin-control:* || "$img" == goblin-runner:* ]]; then
    if ! docker image inspect "$img" >/dev/null 2>&1; then
      log "missing local image $img — run scripts/release/build-images.sh --ref ${GIT_REF}"
      die "cannot export missing local image: $img"
    fi
  else
    log "pull $img"
    docker pull "$img"
  fi
  out="${zpath%.tar.zst}.tar"
  amastan_export_docker_save_image "$img" "$out" || die "docker save failed: $img"
  ZSTD_BIN=$(command -v zstd || true)
  [[ -n $ZSTD_BIN ]] || ZSTD_BIN=/usr/bin/zstd
  [[ -x $ZSTD_BIN ]] || die "zstd required (apt install zstd)"
  "$ZSTD_BIN" -T0 -f "$out" -o "$zpath"
  rm -f "$out"
  log "saved $bundle"
done < <(python3 -c "import json; [print(json.dumps(r)) for r in json.load(open('$UNIQUE_ROWS_FILE'))]")

MANIFEST_PATH="$MANIFEST" OUTPUT_DIR="$OUTPUT_DIR" python3 - <<'PY'
import glob
import json
import os
import subprocess

manifest_path = os.environ["MANIFEST_PATH"]
out_dir = os.environ["OUTPUT_DIR"]
with open(manifest_path) as f:
    payload = json.load(f)
for row in payload.get("images") or []:
    bundle = row.get("bundle") or ""
    zpath = os.path.join(out_dir, bundle)
    if os.path.isfile(zpath):
        row["size_bytes"] = os.path.getsize(zpath)
    ref = (row.get("image") or "").strip()
    if ref:
        r = subprocess.run(
            ["docker", "image", "inspect", "-f", "{{.Id}}", ref],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0:
            row["image_id"] = r.stdout.strip()
files = glob.glob(os.path.join(out_dir, "*.tar.zst"))
payload["bundle_bytes"] = sum(os.path.getsize(p) for p in files)
payload["bundle_file_count"] = len(files)
with open(manifest_path, "w") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
print(f"bundle_bytes={payload['bundle_bytes']} bundle_files={payload['bundle_file_count']}")
PY

log "OK: export complete -> $OUTPUT_DIR"
#!/usr/bin/env bash
# Release-path runner (W3-A / F-184 companion): git archive of HEAD into a temporary directory,
# then the build's pre-Packer steps for real. Fails on any SKIP. Rule 1 of the Wave 3 plan.
#
# Steps: source archive, compose staging with secrets stubs, verify-image-digests.sh,
# check-compose-image-pins.sh, export-images --dry-run.
#
# Self-test hook: AMASTAN_RELEASE_PATH_DROP_SECRET=<name.env> removes that stub after staging
# so the runner must fail (as QA's build did on 2d8c65e5).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ME=release-path-pristine
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
log() { printf '%s: %s\n' "$ME" "$*" >&2; }

command -v docker >/dev/null 2>&1 || die "docker is required (nothing can be rendered without it)"
docker compose version >/dev/null 2>&1 || die "docker compose is required"
docker buildx version >/dev/null 2>&1 || die "docker buildx is required (verify-image-digests exits 2 without it)"
REF=$(git -C "$REPO_ROOT" rev-parse --verify -q HEAD) || die "needs a git checkout (git archive of HEAD)"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/release-path.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
CHECKOUT="$WORK/checkout"
SHIPPED="$WORK/shipped"
STEP_TMP="$WORK/tmp"
LOOKUPS="$WORK/registry-lookups.log"
mkdir "$CHECKOUT" "$SHIPPED" "$STEP_TMP" "$WORK/bin"
: >"$LOOKUPS"

git -C "$REPO_ROOT" archive --format=tar "$REF" | tar -x -C "$CHECKOUT"
# A clean checkout without .git would fall back to local-dev; give it a one-commit repo so the
# pin check tags product images with a real ref. Release runs without .git must pass
# AMASTAN_PRODUCT_IMAGE_TAG (F-182).
git -C "$CHECKOUT" init -q
git -C "$CHECKOUT" add -A -f
git -C "$CHECKOUT" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false \
  commit -q -m "pristine export of $REF"
CHECKOUT_REF=$(git -C "$CHECKOUT" rev-parse HEAD)

(
  # shellcheck source=scripts/productization/image/lib-amastan-source-archive.sh
  source "$REPO_ROOT/scripts/productization/image/lib-amastan-source-archive.sh"
  amastan_git_archive_source "$REF" "$WORK/shipped.tar"
) || die "could not build the image source archive of $REF"
tar -x -C "$SHIPPED" -f "$WORK/shipped.tar"

# docker wrapper: real docker, except the registry lookup (network).
REAL_DOCKER=$(command -v docker)
cat >"$WORK/bin/docker" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-} \${2:-} \${3:-}" == "buildx imagetools inspect" ]]; then
  printf '%s\n' "\${4:-}" >>"$LOOKUPS"
  exit 0
fi
exec "$REAL_DOCKER" "\$@"
EOF
chmod +x "$WORK/bin/docker"

STEP_OUT="$WORK/step.out"
run_step() {
  local name=$1 rc=0
  shift
  (
    cd "$WORK"
    env -u SWG_SSO_ENABLED -u AMASTAN_STACK_ROOT -u AMASTAN_COMMUNITY_SKU_FILE -u AMASTAN_COMMUNITY_PACK \
      -u PYTHONDONTWRITEBYTECODE \
      AMASTAN_PRODUCT_IMAGE_TAG="${AMASTAN_PRODUCT_IMAGE_TAG:-$CHECKOUT_REF}" \
      PATH="$WORK/bin:$PATH" TMPDIR="$STEP_TMP" "$@"
  ) >"$STEP_OUT" 2>&1 || rc=$?
  if [[ $rc -ne 0 ]]; then
    printf '%s: FAIL: %s exited %s\n' "$ME" "$name" "$rc" >&2
    sed 's/^/    /' "$STEP_OUT" >&2
    exit 1
  fi
  if grep -qiE 'compose config failed|env file .* not found|SKIP: docker not installed' "$STEP_OUT"; then
    printf '%s: FAIL: %s exited 0 but its output reports a failed or skipped render\n' "$ME" "$name" >&2
    sed 's/^/    /' "$STEP_OUT" >&2
    exit 1
  fi
  log "ok: $name"
}

REL="$CHECKOUT/scripts/release"

# Optional self-test: drop one secrets stub from the compose staging tree (what the release
# render actually uses), then run compose config — must fail as QA's build did on 2d8c65e5.
if [[ -n ${AMASTAN_RELEASE_PATH_DROP_SECRET:-} ]]; then
  # shellcheck source=scripts/release/lib-community-compose.sh
  source "$CHECKOUT/scripts/release/lib-community-compose.sh"
  # shellcheck source=scripts/release/lib-export-compose-env.sh
  source "$CHECKOUT/scripts/release/lib-export-compose-env.sh"
  export AMASTAN_COMMUNITY_SKU_FILE="$CHECKOUT/config/sku/community-standard.env"
  amastan_export_compose_env_begin "$CHECKOUT" "$CHECKOUT_REF"
  trap 'amastan_export_compose_env_cleanup_once; rm -rf "$WORK"' EXIT
  staging=$AMASTAN_EXPORT_STAGING_DIR
  [[ -d $staging/secrets ]] || die "staging secrets/ missing after compose env begin"
  rm -f "$staging/secrets/${AMASTAN_RELEASE_PATH_DROP_SECRET}"
  cmd=$(amastan_export_compose_cmd "$(amastan_export_release_compose_argv)")
  set +e
  # shellcheck disable=SC2086
  err=$(cd "$staging" && PATH="$WORK/bin:$PATH" eval "$cmd config -q" 2>&1)
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    die "compose config passed although ${AMASTAN_RELEASE_PATH_DROP_SECRET} was dropped from staging"
  fi
  if [[ $err != *"${AMASTAN_RELEASE_PATH_DROP_SECRET}"* && $err != *"not found"* ]]; then
    printf '%s\n' "$err" | sed 's/^/    /' >&2
    die "compose failed but did not name the missing secrets stub"
  fi
  log "OK: failed as expected with ${AMASTAN_RELEASE_PATH_DROP_SECRET} dropped (compose exit $rc)"
  # Non-zero so the calling self-test sees a failure (the defect is reproduced).
  exit 1
fi

run_step "verify-image-digests (pristine export)" bash "$REL/verify-image-digests.sh" --compose-root "$CHECKOUT"
run_step "check-compose-image-pins (pristine export)" \
  env AMASTAN_PRODUCT_IMAGE_TAG="$CHECKOUT_REF" bash "$REL/check-compose-image-pins.sh" "$CHECKOUT"

BUNDLE="$WORK/bundle"
mkdir -p "$BUNDLE"
run_step "export-images --dry-run (pristine export)" \
  env AMASTAN_PRODUCT_IMAGE_TAG="$CHECKOUT_REF" AMASTAN_COMMUNITY_PACK=lite \
  AMASTAN_COMMUNITY_SKU_FILE="$CHECKOUT/config/sku/community-lite.env" \
  bash "$REL/export-images.sh" --ref "$CHECKOUT_REF" --dry-run --output "$BUNDLE"

[[ -f $BUNDLE/manifest.json ]] || die "export-images --dry-run wrote no manifest"
grep -qiE 'dry-run: digest check passed' "$STEP_OUT" || die "export-images --dry-run did not reach the end"

log "OK: release path pristine on $REF (verify + pins + export dry-run)"

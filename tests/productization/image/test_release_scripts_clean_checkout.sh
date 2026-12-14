#!/usr/bin/env bash
# The release-path scripts that render a compose file must work from a clean checkout and
# against the tree the image ships, and leave nothing behind.
#
# Why: the compose files list per-service secrets files as env_file (./secrets/<name>.env) and
# compose refuses to render when one is missing. A clean checkout has none (stack-prepare and
# Setup write them on an appliance). The r1.1.0 proof build died after ten seconds in
# verify-image-digests ("env file .../secrets/cert-rotator.env not found") while local CI was
# green: scripts/ci/test-packs.sh creates empty stubs in the CI checkout before anything else,
# and the build's staging tree linked to that directory.
#
# So nothing here runs in this checkout. The scripts run from
#   1. a pristine export of HEAD (git archive: tracked files only, no stubs, no .env), and
#   2. against the tree the image ships (the allowlist archive of lib-amastan-source-archive.sh),
# which are the render steps of build-qcow2.sh before Packer: verify-image-digests,
# check-compose-image-pins, export-images --print (what build-images.sh runs), export-images
# --dry-run with the pack variables of an edition.
#
# The compose renders are real (docker compose config). Only the registry lookup of
# verify-image-digests (docker buildx imagetools inspect: network) is answered by a wrapper;
# tests/productization/image/test_verify_image_digests.sh does that one for real.
#
# It tests HEAD: commit before you expect a change of a release script to show here.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_release_scripts_clean_checkout
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
note() { printf '%s: %s\n' "$ME" "$*"; }

STATUS_BEFORE=$(git -C "$REPO_ROOT" status --porcelain)
assert_checkout_unchanged() {
  local after
  after=$(git -C "$REPO_ROOT" status --porcelain)
  [[ $after == "$STATUS_BEFORE" ]] || die "checkout git status changed (was [$STATUS_BEFORE], now [$after])"
}

# A check that cannot verify fails: no skip without Docker or outside a git checkout.
command -v docker >/dev/null 2>&1 || die "docker is required (nothing can be rendered without it)"
docker compose version >/dev/null 2>&1 || die "docker compose is required"
docker buildx version >/dev/null 2>&1 || die "docker buildx is required (verify-image-digests skips without it)"
REF=$(git -C "$REPO_ROOT" rev-parse --verify -q HEAD) || die "needs a git checkout (the export is git archive of HEAD)"
if ! git -C "$REPO_ROOT" diff --quiet HEAD -- scripts packaging compose config '*.yml' 2>/dev/null; then
  note "note: the working tree differs from HEAD; this test exports HEAD ($REF)"
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/release-clean.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
REAL_DOCKER=$(command -v docker)
CHECKOUT="$WORK/checkout"
SHIPPED="$WORK/shipped"
STEP_TMP="$WORK/tmp"
LOOKUPS="$WORK/registry-lookups.log"
mkdir "$CHECKOUT" "$SHIPPED" "$STEP_TMP" "$WORK/bin"
: >"$LOOKUPS"

# --- the two trees -----------------------------------------------------------------------
git -C "$REPO_ROOT" archive --format=tar "$REF" | tar -x -C "$CHECKOUT"
# A clean checkout is a git checkout: the scripts tag the product images with its HEAD (in a
# tree without .git they say "local-dev", which the pin check rightly refuses). The export
# becomes a one-commit repository of its own, so nothing reaches back into this one.
git -C "$CHECKOUT" init -q
git -C "$CHECKOUT" add -A -f
git -C "$CHECKOUT" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false \
  commit -q -m "pristine export of $REF"
[[ -z $(git -C "$CHECKOUT" status --short --ignored) ]] || die "the pristine export is not clean after its commit"
(
  # shellcheck source=scripts/productization/image/lib-amastan-source-archive.sh
  source "$REPO_ROOT/scripts/productization/image/lib-amastan-source-archive.sh"
  amastan_git_archive_source "$REF" "$WORK/shipped.tar"
) || die "could not build the image source archive of $REF"
tar -x -C "$SHIPPED" -f "$WORK/shipped.tar"

assert_pristine() {
  local tree=$1 what=$2 f
  [[ ! -e $tree/.env ]] || die "$what has a .env"
  for f in "$tree"/secrets/*.env; do
    [[ -e $f || -L $f ]] || continue
    die "$what has a per-service secrets file: ${f#"$tree"/}"
  done
}
assert_pristine "$CHECKOUT" "the pristine export"
assert_pristine "$SHIPPED" "the tree the image ships"
[[ -f $CHECKOUT/docker-compose.yml && -f $SHIPPED/docker-compose.yml ]] || die "an export has no docker-compose.yml"
grep -q 'secrets/cert-rotator.env' "$CHECKOUT/docker-compose.yml" ||
  die "docker-compose.yml no longer lists secrets/cert-rotator.env as env_file: this test is about that"

listing() { (cd "$1" && find . -mindepth 1 -path ./.git -prune -o -printf '%y %m %s %p\n' | LC_ALL=C sort); }
listing "$CHECKOUT" >"$WORK/checkout.before"
listing "$SHIPPED" >"$WORK/shipped.before"

# --- docker wrapper: real docker, except the registry lookup --------------------------------
cat >"$WORK/bin/docker" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-} \${2:-} \${3:-}" == "buildx imagetools inspect" ]]; then
  printf '%s\n' "\${4:-}" >>"$LOOKUPS"
  exit 0
fi
exec "$REAL_DOCKER" "\$@"
EOF
chmod +x "$WORK/bin/docker"

# --- run a step: from a neutral directory, a private TMPDIR, no stack variables inherited ---
STEP_OUT="$WORK/step.out"
run_step() {
  local name=$1 rc=0
  shift
  (
    cd "$WORK"
    env -u SWG_SSO_ENABLED -u AMASTAN_STACK_ROOT -u AMASTAN_COMMUNITY_SKU_FILE -u AMASTAN_COMMUNITY_PACK \
      -u AMASTAN_PRODUCT_IMAGE_TAG \
      -u PYTHONDONTWRITEBYTECODE PATH="$WORK/bin:$PATH" TMPDIR="$STEP_TMP" "$@"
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
  leftovers=$(find "$STEP_TMP" -mindepth 1 -maxdepth 1 | head -5)
  [[ -z $leftovers ]] || die "$name left temporary files behind: $leftovers"
  note "ok: $name"
}
step_has() { grep -qE -- "$1" "$STEP_OUT" || { sed 's/^/    /' "$STEP_OUT" >&2; die "$2"; }; }

REL="$CHECKOUT/scripts/release"

# --- 1. from the pristine export -------------------------------------------------------
run_step "verify-image-digests (pristine export)" bash "$REL/verify-image-digests.sh"
[[ -s $LOOKUPS ]] || die "verify-image-digests looked up no image: the render gave it nothing"
lookups_checkout=$(sort -u "$LOOKUPS" | wc -l)
# Every image is looked up: the count is in the last line and equals the lookups; the official
# images without a namespace (as docker.io/library/<name>) and the three SSO images are among
# them; the only entries not looked up are the local build tags, each named.
step_has "all registry digests resolved: $lookups_checkout of $lookups_checkout images " \
  "verify-image-digests: the last line does not say '$lookups_checkout of $lookups_checkout images' ($(tail -n1 "$STEP_OUT"))"
for want in 'docker.io/library/mongo:' 'docker.io/library/redis:' 'docker.io/library/haproxy:' \
  'docker.io/library/postgres:16-alpine@sha256:' 'docker.io/library/python:3.12-alpine@sha256:' \
  'quay.io/keycloak/keycloak:'; do
  grep -q "^$want" "$LOOKUPS" || die "verify-image-digests did not look up $want (looked up: $(sort -u "$LOOKUPS" | cut -d@ -f1 | paste -sd' '))"
done
grep -vE '^[a-z0-9.-]+\.[a-z]+(:[0-9]+)?/|^[a-z0-9._-]+/' "$LOOKUPS" | head -3 | grep -q . &&
  die "a lookup has no registry or namespace: $(grep -vE '^[a-z0-9.-]+\.[a-z]+(:[0-9]+)?/|^[a-z0-9._-]+/' "$LOOKUPS" | head -3)"
skips=$(grep -c 'skip local build tag' "$STEP_OUT" || true)
grep -E ': skip ' "$STEP_OUT" | grep -vE 'skip local build tag \(not a registry manifest\): (amastan/[a-z0-9._-]+|goblin-(control|runner)):' | grep -q . &&
  die "verify-image-digests skipped something that is not a local build tag: $(grep -E ': skip ' "$STEP_OUT" | head -3)"
[[ $skips -ge 5 ]] || die "verify-image-digests names only $skips skipped local build tags"
# The registry refusing (rate limit, no network) is an error with its message, not a pass.
cat >"$WORK/bin/docker.refuse" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-} \${2:-} \${3:-}" == "buildx imagetools inspect" ]]; then
  if [[ "\${4:-}" == docker.io/library/redis:* ]]; then
    echo "ERROR: toomanyrequests: You have reached your pull rate limit." >&2
    exit 1
  fi
  exit 0
fi
exec "$REAL_DOCKER" "\$@"
EOF
chmod +x "$WORK/bin/docker.refuse"
mv "$WORK/bin/docker" "$WORK/bin/docker.ok"
cp "$WORK/bin/docker.refuse" "$WORK/bin/docker"
if (cd "$WORK" && env -u SWG_SSO_ENABLED PATH="$WORK/bin:$PATH" TMPDIR="$STEP_TMP" bash "$REL/verify-image-digests.sh") >"$STEP_OUT" 2>&1; then
  die "verify-image-digests passed although the registry refused one image"
fi
step_has 'FAILED docker.io/library/redis:.*toomanyrequests: You have reached your pull rate limit' "the registry's refusal is not shown with its message"
step_has "$((lookups_checkout - 1)) of $lookups_checkout images resolved" "the failed run does not say how many resolved"
cp "$WORK/bin/docker.ok" "$WORK/bin/docker"

run_step "check-compose-image-pins (pristine export)" bash "$REL/check-compose-image-pins.sh" "$CHECKOUT"

run_step "export-images --print (pristine export; the render step of build-images.sh)" \
  bash "$REL/export-images.sh" --ref "$REF" --print
step_has $'^sidecar-a\tamastan/sidecar:'"$REF"'$' "export-images --print has no sidecar-a row tagged with the ref"
step_has $'^cert-rotator\tamastan/cert-rotator:' "export-images --print has no cert-rotator row (the service that lists secrets/cert-rotator.env)"
step_has $'^mongo-rs-0\tmongo:' "export-images --print has no mongo-rs-0 row"
# The release path asks for the sso profile itself: the three SSO images are in the list, and the
# list is the same whatever SWG_SSO_ENABLED says in the build environment.
step_has $'^keycloak\tquay.io/keycloak/keycloak:[^\t]*@sha256:' "export-images --print has no keycloak row"
step_has $'^keycloak-db\tpostgres:16-alpine@sha256:' "export-images --print has no keycloak-db (PostgreSQL) row"
step_has $'^keycloak-init\tpython:3.12-alpine@sha256:' "export-images --print has no keycloak-init row"
grep -vE '^export-images: compose env: ' "$STEP_OUT" >"$WORK/print.unset"
for sso in 0 1; do
  run_step "export-images --print with SWG_SSO_ENABLED=$sso in the environment" \
    env SWG_SSO_ENABLED="$sso" bash "$REL/export-images.sh" --ref "$REF" --print
  grep -vE '^export-images: compose env: ' "$STEP_OUT" >"$WORK/print.$sso"
  diff -u "$WORK/print.unset" "$WORK/print.$sso" >&2 || die "export-images --print differs with SWG_SSO_ENABLED=$sso in the environment"
done

for edition in lite:community-lite.env community:community-standard.env; do
  pack=${edition%%:*} sku=${edition#*:}
  rm -rf "$WORK/bundle"
  # As build-qcow2.sh stage_image_bundles calls it for --edition <pack>; --dry-run stops before pull/save.
  run_step "export-images --dry-run (pristine export, edition $pack)" \
    env AMASTAN_PRODUCT_IMAGE_TAG="$REF" AMASTAN_COMMUNITY_PACK="$pack" \
    AMASTAN_COMMUNITY_SKU_FILE="$CHECKOUT/config/sku/$sku" \
    bash "$REL/export-images.sh" --ref "$REF" --dry-run --output "$WORK/bundle"
  step_has 'dry-run: digest check passed; manifest written' "export-images --dry-run ($pack) did not reach the end"
  python3 - "$WORK/bundle/manifest.json" "$REF" <<'PY' || die "export-images --dry-run ($pack): manifest is not usable"
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc.get("git_ref") == sys.argv[2], doc.get("git_ref")
assert int(doc.get("image_count") or 0) >= 10, doc.get("image_count")
refs = [str(row.get("image") or "") for row in doc.get("images") or []]
for want in ("quay.io/keycloak/keycloak:", "postgres:16-alpine@sha256:", "python:3.12-alpine@sha256:"):
    assert any(r.startswith(want) for r in refs), f"the manifest has no {want} image: an appliance could not turn SSO on without a registry"
PY
done

# --- 2. against the tree the image ships ------------------------------------------------
# The shipped tree has no .git by design. Real no-.git callers pass AMASTAN_PRODUCT_IMAGE_TAG
# (see test_check_compose_image_pins_no_git.sh and release-path-pristine.sh); never local-dev.
: >"$LOOKUPS"
run_step "verify-image-digests --compose-root (shipped tree)" \
  env AMASTAN_PRODUCT_IMAGE_TAG="$REF" bash "$REL/verify-image-digests.sh" --compose-root "$SHIPPED"
step_has 'all registry digests resolved: [0-9]+ of [0-9]+ images ' "verify-image-digests (shipped tree) did not reach the end"
lookups_shipped=$(sort -u "$LOOKUPS" | wc -l)
[[ $lookups_shipped -eq $lookups_checkout ]] ||
  die "the shipped tree renders $lookups_shipped registry images, the checkout $lookups_checkout: the image would not match what was verified"
# check-compose-image-pins is not run against the shipped tree: it tags the product images with
# the git HEAD of the tree it renders, the shipped tree has no .git, and without a product tag
# it refuses (F-182). The render it would do is the one verify-image-digests has just done.

# --- 3. nothing left behind ---------------------------------------------------------------
listing "$CHECKOUT" >"$WORK/checkout.after"
listing "$SHIPPED" >"$WORK/shipped.after"
diff -u "$WORK/checkout.before" "$WORK/checkout.after" >&2 || die "a release script changed the checkout it ran from"
[[ -z $(git -C "$CHECKOUT" status --short --ignored) ]] || die "a release script left a file in the checkout: $(git -C "$CHECKOUT" status --short --ignored | head -3)"
diff -u "$WORK/shipped.before" "$WORK/shipped.after" >&2 || die "a release script changed the tree it rendered"
assert_pristine "$CHECKOUT" "the pristine export, after the run,"
assert_pristine "$SHIPPED" "the shipped tree, after the run,"

# --- 4. the staging tree itself -----------------------------------------------------------
# Its secrets/ is its own directory (not a link to the checkout's), with an empty 0600 file for
# every file the compose files name, and only those. The names are read from the compose files;
# the CI helper keeps a list for test checkouts, and the two must agree.
DIRTY="$WORK/dirty"
cp -a "$CHECKOUT" "$DIRTY"
SENTINEL="fixture-not-a-secret-must-never-reach-a-release-render"
printf 'CERT_ROTATOR_API_TOKEN=%s\n' "$SENTINEL" >"$DIRTY/secrets/cert-rotator.env"
printf 'X=1\n' >"$DIRTY/secrets/left-by-a-test.env"
(
  cd "$WORK"
  export TMPDIR="$STEP_TMP"; unset PYTHONDONTWRITEBYTECODE
  unset SWG_SSO_ENABLED AMASTAN_STACK_ROOT AMASTAN_COMMUNITY_PACK AMASTAN_PRODUCT_IMAGE_TAG
  export AMASTAN_COMMUNITY_SKU_FILE="$DIRTY/config/sku/community-standard.env"
  # shellcheck source=scripts/release/lib-community-compose.sh
  source "$DIRTY/scripts/release/lib-community-compose.sh"
  # shellcheck source=scripts/release/lib-export-compose-env.sh
  source "$DIRTY/scripts/release/lib-export-compose-env.sh"
  die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
  amastan_export_compose_env_begin "$DIRTY" "$REF"
  trap 'amastan_export_compose_env_cleanup_once' EXIT
  staging=$AMASTAN_EXPORT_STAGING_DIR
  [[ -d $staging/secrets && ! -L $staging/secrets ]] || die "staging secrets/ is a link, or missing"
  [[ $(stat -c %a "$staging/secrets") == 700 ]] || die "staging secrets/ is not mode 0700"
  staged=$(cd "$staging/secrets" && find . -mindepth 1 -printf '%f\n' | LC_ALL=C sort | paste -sd' ')
  named=$(amastan_export_compose_secret_env_names "$DIRTY" | paste -sd' ')
  [[ -n $named ]] || die "no secrets file name was read from the compose files"
  [[ $staged == "$named" ]] || die "staged [$staged], the compose files name [$named]"
  helper=$(sed -n 's/^for f in \(.*\); do$/\1/p' "$DIRTY/scripts/ci/ensure-compose-secret-stubs.sh" | tr ' ' '\n' | LC_ALL=C sort | paste -sd' ')
  [[ $helper == "$named" ]] ||
    die "the compose files name [$named], scripts/ci/ensure-compose-secret-stubs.sh lists [$helper]: update the helper"
  for f in "$staging"/secrets/*; do
    [[ -f $f && ! -L $f && ! -s $f && $(stat -c %a "$f") == 600 ]] || die "staged ${f##*/} is not an empty regular 0600 file"
  done
  cmd=$(amastan_export_compose_cmd "$(amastan_community_compose_argv)")
  # The checkout's own files (a sentinel value, a stray file) are not what is rendered.
  # shellcheck disable=SC2086
  json=$(cd "$staging" && eval "$cmd config --format json") || die "the staging tree does not render"
  [[ $json != *"$SENTINEL"* ]] || die "a value of the checkout's secrets/cert-rotator.env reached the release render"
  # And the stubs are what makes it render: without one, compose refuses (the build failure).
  rm -f "$staging/secrets/cert-rotator.env"
  # shellcheck disable=SC2086
  if err=$(cd "$staging" && eval "$cmd config -q" 2>&1); then
    die "the render passes without secrets/cert-rotator.env: this test would not have caught the build failure"
  fi
  [[ $err == *"secrets/cert-rotator.env"*"not found"* ]] || die "unexpected error without the stub: $err"
) || exit 1
grep -q "$SENTINEL" "$DIRTY/secrets/cert-rotator.env" || die "the staging step wrote to the checkout's secrets/cert-rotator.env"
[[ $(cat "$DIRTY/secrets/left-by-a-test.env") == "X=1" ]] || die "the staging step touched another file of the checkout's secrets/"
leftovers=$(find "$STEP_TMP" -mindepth 1 -maxdepth 1 | head -5)
[[ -z $leftovers ]] || die "the staging library left temporary files behind: $leftovers"

assert_checkout_unchanged
note "OK: release scripts render from a pristine export of $REF and against the shipped tree ($lookups_checkout registry images), nothing left behind"

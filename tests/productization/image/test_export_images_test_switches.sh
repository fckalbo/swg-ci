#!/usr/bin/env bash
# F-181 / Rule 9: the shipped export path has no switch that skips a pull, a save or
# digest verification. AMASTAN_EXPORT_SKIP_REGISTRY_VERIFY, AMASTAN_EXPORT_FAKE_DOCKER,
# AMASTAN_EXPORT_ALLOW_TEST_SWITCHES and AMASTAN_EXPORT_SKIP_PULL must not appear in
# export-images.sh. Self-tests inject a fake docker (and a stub verify-image-digests.sh
# in a temp tree) on their own PATH — never a product-side env gate.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/release/export-images.sh"
ME=test_export_images_test_switches
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

STATUS_BEFORE=$(git -C "$REPO_ROOT" status --porcelain)
assert_checkout_unchanged() {
  local after
  after=$(git -C "$REPO_ROOT" status --porcelain)
  [[ $after == "$STATUS_BEFORE" ]] || die "checkout git status changed (was [$STATUS_BEFORE], now [$after])"
}

[[ -f $SCRIPT ]] || die "missing $SCRIPT"

for sw in AMASTAN_EXPORT_SKIP_REGISTRY_VERIFY AMASTAN_EXPORT_FAKE_DOCKER \
  AMASTAN_EXPORT_ALLOW_TEST_SWITCHES AMASTAN_EXPORT_SKIP_PULL; do
  if grep -q -F "$sw" "$SCRIPT"; then
    die "shipped export-images.sh still references $sw (Rule 9: no test switch in product code)"
  fi
done

# Setting the removed names must not skip verify: dry-run still invokes verify-image-digests.sh.
# Use a temp tree with a stub verify that records the call, and a fake docker on PATH.
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/tree/scripts/release"
# Symlink farm so REPO_ROOT of the copied export script resolves to the temp tree.
# Skip bin/: never risk writing a fake docker into the checkout through a symlink.
for item in "$REPO_ROOT"/*; do
  bn=$(basename "$item")
  [[ $bn == scripts || $bn == bin ]] && continue
  ln -s "$item" "$W/tree/$bn"
done
mkdir -p "$W/tree/scripts"
for item in "$REPO_ROOT/scripts"/*; do
  bn=$(basename "$item")
  [[ $bn == release ]] && continue
  ln -s "$item" "$W/tree/scripts/$bn"
done
for item in "$REPO_ROOT/scripts/release"/*; do
  bn=$(basename "$item")
  [[ $bn == verify-image-digests.sh || $bn == export-images.sh ]] && continue
  ln -s "$item" "$W/tree/scripts/release/$bn"
done
cp "$SCRIPT" "$W/tree/scripts/release/export-images.sh"
# Stub verify: always OK, record that it ran.
cat >"$W/tree/scripts/release/verify-image-digests.sh" <<'EOF'
#!/usr/bin/env bash
printf 'verify-ran\n' >>"${VERIFY_LOG:?}"
exit 0
EOF
chmod +x "$W/tree/scripts/release/verify-image-digests.sh"

# Fake docker lives only under this test's temp bin/ (on PATH), never under the tree or checkout.
cat >"$W/bin/docker" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  compose)
    if [[ "$*" == *config* && "$*" == *json* ]]; then
      printf '%s\n' '{"services":{"web":{"image":"example.invalid/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}'
      exit 0
    fi
    if [[ "$*" == *config* ]]; then
      exit 0
    fi
    ;;
esac
# Anything else: pretend success for dry-run plumbing.
exit 0
EOF
chmod +x "$W/bin/docker"

VERIFY_LOG="$W/verify.log"
: >"$VERIFY_LOG"
OUT="$W/out"
set +e
env AMASTAN_EXPORT_SKIP_REGISTRY_VERIFY=1 AMASTAN_EXPORT_FAKE_DOCKER=1 \
  AMASTAN_EXPORT_ALLOW_TEST_SWITCHES=1 AMASTAN_EXPORT_SKIP_PULL='example.invalid/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  AMASTAN_PRODUCT_IMAGE_TAG=deadbeef \
  VERIFY_LOG="$VERIFY_LOG" PATH="$W/bin:/usr/bin:/bin" \
  bash "$W/tree/scripts/release/export-images.sh" --dry-run --output "$W/bundle" >"$OUT" 2>&1
set -e

# We only require that verify was still invoked despite the env vars (Rule 9).
# The dry-run may still fail later on compose staging; that is fine.
if ! grep -q 'verify-ran' "$VERIFY_LOG"; then
  sed 's/^/    /' "$OUT" >&2
  die "verify-image-digests.sh was not called while SKIP_REGISTRY_VERIFY was set in the environment"
fi
[[ ! -e $REPO_ROOT/bin/docker ]] || die "fake docker was written into the checkout at bin/docker"

assert_checkout_unchanged
printf '%s: OK\n' "$ME"

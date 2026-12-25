#!/usr/bin/env bash
# build-qcow2.sh --edition (plan D2 / WP7): one source, two artifacts.
#  - lite ships no licence token and no AI weights; community needs both;
#    a release build without --edition is refused.
#  - each edition renders its own pack for the container export and its own disk size.
#  - container bundles are reused only when exported from the commit being built
#    (rc5-rc13 shipped containers exported from 773fec2a whatever the build commit).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
die() { printf 'test_build_qcow2_edition: %s\n' "$*" >&2; exit 1; }
fn() { sed -n "/^$1() {\$/,/^}\$/p" "$SRC"; }
resolve=$(fn resolve_edition); weights=$(fn stage_ai_weights)
bundles=$(fn stage_image_bundles); gitref=$(fn bundle_git_ref)
[[ -n $resolve && -n $weights && -n $bundles && -n $gitref ]] || die "build-qcow2.sh functions not found"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/edition.XXXXXX"); trap 'rm -rf "$tmp"' EXIT

edition() { # edition EDITION TOKEN WEIGHTS DEV PRINT -> prints "pack sku disk"
  bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
    EDITION='$1' TOKEN_FILE='$2' AI_WEIGHTS_DIR='$3' DEV_BUILD=$4 PRINT_ONLY=$5
    $resolve
    resolve_edition; echo \"\$EXPORT_PACK \$EXPORT_SKU_FILE \$DISK_SIZE\""
}
[[ $(edition lite "" "" 0 0) == "lite community-lite.env 80G" ]] || die "lite must render the lite pack on an 80G disk"
[[ $(edition community tok w 0 0) == "community community-standard.env 150G" ]] || die "community must render the community pack on a 150G disk"
edition lite tok "" 0 0 2>/dev/null && die "lite with a licence token must fail"
edition lite "" w 0 0 2>/dev/null && die "lite with AI weights must fail"
edition "" tok w 0 0 2>/dev/null && die "release build without --edition must fail"
edition "" "" "" 1 0 >/dev/null || die "--dev build may omit --edition"
edition enterprise "" "" 0 0 2>/dev/null && die "unknown edition must fail"

# Lite stages no weights even if a weights dir would be complete.
mkdir -p "$tmp/payload/ai-lite-weights"
bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
  EDITION=lite AI_WEIGHTS_DIR='' ALLOW_MISSING_AI_WEIGHTS=0 DEV_BUILD=0 PRINT_ONLY=0
  $weights
  stage_ai_weights '$tmp/payload'" || die "lite weights staging must pass without weights"
[[ ! -e $tmp/payload/ai-lite-weights ]] || die "lite payload must not carry ai-lite-weights"

# Bundle reuse: same ref reuses; another ref re-exports (export stubbed to a marker).
bundle() { # bundle MANIFEST_REF BUILD_REF -> "reuse" | "export"
  local d="$tmp/b-$1-$2"; mkdir -p "$d"
  printf '{"git_ref": "%s"}\n' "$1" >"$d/manifest.json"; : >"$d/x.tar.zst"
  bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
    IMAGE_BUNDLE_DIR='$d' GIT_REF='$2' DEV_BUILD=0 REPO_ROOT='$tmp/norepo'
    image_bundle_has_artifacts() { compgen -G \"\$1/*.tar.zst\" >/dev/null; }
    verify_manifest_bundles_complete() { :; }
    $gitref
    $bundles
    stage_image_bundles && echo reuse" 2>/dev/null || echo export
}
[[ $(bundle aaaa aaaa) == reuse ]] || die "a bundle exported from the build commit must be reused"
[[ $(bundle 773fec2a bbbb) == export ]] || die "a bundle from another commit must not be reused"
[[ ! -e $tmp/b-773fec2a-bbbb/x.tar.zst ]] || die "stale bundle files must be removed before export"

echo "test_build_qcow2_edition: OK"

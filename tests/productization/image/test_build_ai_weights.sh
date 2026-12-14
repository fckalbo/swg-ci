#!/usr/bin/env bash
# build-qcow2.sh stage_ai_weights: a release build must ship complete ai-lite weights
# with a SHA-256 manifest (rc11: without weights the gateway failed closed on every
# request). Dev / --print / --allow-missing-ai-weights may skip them.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
die() { printf 'test_build_ai_weights: %s\n' "$*" >&2; exit 1; }
fn=$(sed -n '/^stage_ai_weights() {$/,/^}$/p' "$SRC")
[[ -n $fn ]] || die "stage_ai_weights not found in build-qcow2.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/aiw.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
run() { # run AI_WEIGHTS_DIR ALLOW DEV PRINT
  bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
    AI_WEIGHTS_DIR='$1' ALLOW_MISSING_AI_WEIGHTS=$2 DEV_BUILD=$3 PRINT_ONLY=$4
    $fn
    stage_ai_weights '$tmp/payload'"
}
mkdir -p "$tmp/payload"
run "" 0 0 0 2>/dev/null && die "release build without --ai-weights must fail"
run "" 1 0 0 || die "--allow-missing-ai-weights must pass"
run "" 0 1 0 || die "--dev must pass without weights"
run "" 0 0 1 || die "--print must pass without weights"
w="$tmp/w"; mkdir -p "$w/edge_ai/tokenizer" "$w/heavy_ai/tokenizer"
echo e >"$w/edge_ai/model.onnx"; echo t >"$w/edge_ai/tokenizer/vocab.txt"; echo t >"$w/heavy_ai/tokenizer/tokenizer.json"
run "$w" 0 0 0 2>/dev/null && die "incomplete weights (no heavy_ai/model.onnx) must fail"
echo h >"$w/heavy_ai/model.onnx"
run "$w" 0 0 0 || die "complete weights must stage"
[[ -s $tmp/payload/ai-lite-weights/SHA256SUMS ]] || die "no SHA256SUMS staged"
(cd "$tmp/payload/ai-lite-weights" && sha256sum --quiet --strict -c SHA256SUMS) || die "staged manifest does not verify"
[[ $(wc -l <"$tmp/payload/ai-lite-weights/SHA256SUMS") -eq 4 ]] || die "manifest should list 4 files"
echo "test_build_ai_weights: OK"

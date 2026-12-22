#!/usr/bin/env bash
# build-qcow2.sh stage_ai_weights: a release build must ship complete ai-lite weights
# with a SHA-256 manifest (rc11: without weights the gateway failed closed on every
# request). Dev / --print / --allow-missing-ai-weights may skip them.
# W6F-AI-WEIGHTS: the build (and ai-lite/scripts/stage-weights.sh) refuses weights whose ONNX input
# length is not the length ai-lite sends (Community shipped a page model fixed at 128 tokens while
# ai-lite sends 256), and a model it cannot read.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
STUB="$REPO_ROOT/tests/fixtures/ai-lite/make-onnx-stub.py"
die() { printf 'test_build_ai_weights: %s\n' "$*" >&2; exit 1; }
fn=$(sed -n '/^stage_ai_weights() {$/,/^}$/p' "$SRC")
[[ -n $fn ]] || die "stage_ai_weights not found in build-qcow2.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/aiw.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
run() { # run AI_WEIGHTS_DIR ALLOW DEV PRINT
  bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
    REPO_ROOT='$REPO_ROOT' AI_WEIGHTS_DIR='$1' ALLOW_MISSING_AI_WEIGHTS=$2 DEV_BUILD=$3 PRINT_ONLY=$4
    $fn
    stage_ai_weights '$tmp/payload'"
}
weights() { # weights DIR EDGE_SEQ HEAVY_SEQ: a complete weights dir with ONNX stubs
  mkdir -p "$1/edge_ai/tokenizer" "$1/heavy_ai/tokenizer"
  python3 "$STUB" "$1/edge_ai/model.onnx" "$2" --extra-field
  python3 "$STUB" "$1/heavy_ai/model.onnx" "$3" --extra-field
  echo t >"$1/edge_ai/tokenizer/vocab.txt"; echo t >"$1/heavy_ai/tokenizer/tokenizer.json"
}
mkdir -p "$tmp/payload"
run "" 0 0 0 2>/dev/null && die "release build without --ai-weights must fail"
run "" 1 0 0 || die "--allow-missing-ai-weights must pass"
run "" 0 1 0 || die "--dev must pass without weights"
run "" 0 0 1 || die "--print must pass without weights"

w="$tmp/w"; weights "$w" 128 256
rm "$w/heavy_ai/model.onnx"
run "$w" 0 0 0 2>/dev/null && die "incomplete weights (no heavy_ai/model.onnx) must fail"

# The shipped keep3 set: page model fixed at 128 tokens, ai-lite sends 256.
k="$tmp/keep3"; weights "$k" 128 128
if out=$(run "$k" 0 0 0 2>&1); then die "a page model fixed at 128 tokens must be refused (ai-lite sends 256)"; fi
grep -q 'heavy_ai/model.onnx takes 128 tokens' <<<"$out" || die "refusal must name the model and its length: $out"
grep -q 'ai-lite sends 256' <<<"$out" || die "refusal must name the length ai-lite sends: $out"
grep -q 'stage-weights.sh' <<<"$out" || die "refusal must say how to fix it: $out"
[[ ! -e $tmp/payload/ai-lite-weights ]] || die "refused weights must not be left in the payload"
e="$tmp/edge256"; weights "$e" 256 256
run "$e" 0 0 0 >/dev/null 2>&1 && die "a URL model fixed at 256 tokens must be refused (ai-lite sends 128)"

# A model the check cannot read is refused, never waved through.
j="$tmp/junk"; weights "$j" 128 256; echo h >"$j/heavy_ai/model.onnx"
if out=$(run "$j" 0 0 0 2>&1); then die "an unreadable heavy_ai/model.onnx must be refused"; fi
grep -q 'REFUSED' <<<"$out" || die "unreadable model must say REFUSED: $out"
: >"$j/heavy_ai/model.onnx"
run "$j" 0 0 0 2>/dev/null && die "an empty heavy_ai/model.onnx must be refused"

w="$tmp/ok"; weights "$w" 128 256
run "$w" 0 0 0 >/dev/null || die "complete weights at 128/256 tokens must stage"
[[ -s $tmp/payload/ai-lite-weights/SHA256SUMS ]] || die "no SHA256SUMS staged"
(cd "$tmp/payload/ai-lite-weights" && sha256sum --quiet --strict -c SHA256SUMS) || die "staged manifest does not verify"
[[ $(wc -l <"$tmp/payload/ai-lite-weights/SHA256SUMS") -eq 4 ]] || die "manifest should list 4 files"
d="$tmp/dyn"; weights "$d" seq seq
run "$d" 0 0 0 >/dev/null || die "a dynamic sequence dim takes any length and must stage"

# stage-weights.sh: same check before anything replaces the destination.
s="$tmp/src"; mkdir -p "$s/edge_ai/tokenizer" "$s/heavy_ai/tokenizer"
python3 "$STUB" "$s/edge_ai/model.onnx" 128; python3 "$STUB" "$s/heavy_ai/model_fp32.onnx" 128
echo t >"$s/edge_ai/tokenizer/vocab.txt"; echo t >"$s/heavy_ai/tokenizer/tokenizer.json"
dest="$tmp/dest"; weights "$dest" 128 256; before=$(sha256sum "$dest/heavy_ai/model.onnx")
if out=$(env -u AI_LITE_MAX_LENGTH -u AI_LITE_MAX_LENGTH_EDGE -u AI_LITE_MAX_LENGTH_HEAVY \
  AI_LITE_SRC="$s" bash "$REPO_ROOT/ai-lite/scripts/stage-weights.sh" "$dest" 2>&1); then
  die "stage-weights.sh must refuse a page model fixed at 128 tokens"
fi
grep -q 'heavy_ai/model.onnx takes 128 tokens' <<<"$out" || die "stage-weights refusal must name the mismatch: $out"
[[ $(sha256sum "$dest/heavy_ai/model.onnx") == "$before" ]] || die "a refused set must leave the destination as it was"
compgen -G "$dest.staging.*" >/dev/null && die "stage-weights left a staging directory behind"
python3 "$STUB" "$s/heavy_ai/model_fp32.onnx" 256
env -u AI_LITE_MAX_LENGTH -u AI_LITE_MAX_LENGTH_EDGE -u AI_LITE_MAX_LENGTH_HEAVY \
  AI_LITE_SRC="$s" bash "$REPO_ROOT/ai-lite/scripts/stage-weights.sh" "$dest" >/dev/null ||
  die "stage-weights.sh must stage a matching set"
cmp -s "$s/heavy_ai/model_fp32.onnx" "$dest/heavy_ai/model.onnx" || die "stage-weights did not install the heavy model"
# W6F AI-WEIGHTS R3 (P4): an explicit length of 0 or below is a usage error, never read as "not set".
chk="$REPO_ROOT/ai-lite/scripts/check-onnx-input-length.py"
for flag in --max-length-edge --max-length-heavy; do
  for bad in 0 -1; do
    if out=$(python3 -I "$chk" "$w" "$flag" "$bad" 2>&1); then die "$flag $bad must be a usage error, not 'unset'"; fi
    grep -q -- "$flag" <<<"$out" || die "$flag $bad: the error must name the flag: $out"
  done
done
python3 -I "$chk" "$w" --max-length-edge 128 --max-length-heavy 256 >/dev/null || die "explicit matching lengths must pass"
echo "test_build_ai_weights: OK"

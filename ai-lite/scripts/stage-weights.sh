#!/usr/bin/env bash
# Stage ai-lite ONNX + tokenizers into a host weights dir. Never commits weights.
# Default profile: DistilBERT INT8 edge + DeBERTa fp32 heavy (PLANED 23).
# Keep3 rollback: AI_LITE_PROFILE=keep3 (its page model takes 128 tokens: ai-lite must then run with
# AI_LITE_MAX_LENGTH_HEAVY=128, which no shipped layout sets, so the image build refuses keep3).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROFILE="${AI_LITE_PROFILE:-distilbert}"
DEST="${1:-${AI_LITE_WEIGHTS_HOST:-$ROOT/var/ai-lite-weights}}"

if [[ "$PROFILE" == "keep3" ]]; then
  SRC="${AI_LITE_SRC:-$ROOT/ai-lite-workspace/onnx}"
  EDGE_ONNX="${SRC}/edge_ai/edge_ai_int8_selective_keep3_L128.onnx"
  HEAVY_ONNX="${SRC}/heavy_ai/heavy_ai_int8_L128.onnx"
  EDGE_TOK="${SRC}/edge_ai/tokenizer"
  HEAVY_TOK="${SRC}/heavy_ai/tokenizer"
else
  SRC="${AI_LITE_SRC:-$ROOT/ai-lite-workspace/retrain-2026-11-10/onnx}"
  EDGE_ONNX="${SRC}/edge_ai/model.onnx"
  # INT8 DeBERTa is broken (PyTorch 0.99 vs INT8 ~0.12). Stage fp32 only.
  HEAVY_ONNX="${SRC}/heavy_ai/model_fp32.onnx"
  EDGE_TOK="${SRC}/edge_ai/tokenizer"
  HEAVY_TOK="${SRC}/heavy_ai/tokenizer"
fi

[[ -f "$EDGE_ONNX" ]] || { echo "missing $EDGE_ONNX" >&2; exit 1; }
[[ -f "$HEAVY_ONNX" ]] || { echo "missing $HEAVY_ONNX" >&2; exit 1; }
[[ -d "$EDGE_TOK" ]] || { echo "missing edge tokenizer $EDGE_TOK" >&2; exit 1; }
[[ -d "$HEAVY_TOK" ]] || { echo "missing heavy tokenizer $HEAVY_TOK" >&2; exit 1; }

# W6F-AI-WEIGHTS: stage next to DEST and check the ONNX input length against what ai-lite sends
# (its defaults, or AI_LITE_MAX_LENGTH_EDGE / AI_LITE_MAX_LENGTH / AI_LITE_MAX_LENGTH_HEAVY when set,
# as ai-lite reads them) before replacing anything in DEST. A refused set leaves DEST as it was.
mkdir -p "$DEST"
STAGE="$(mktemp -d "${DEST%/}.staging.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/edge_ai/tokenizer" "$STAGE/heavy_ai/tokenizer"
install -m 644 "$EDGE_ONNX" "$STAGE/edge_ai/model.onnx"
install -m 644 "$HEAVY_ONNX" "$STAGE/heavy_ai/model.onnx"
cp -a "${EDGE_TOK}/." "$STAGE/edge_ai/tokenizer/"
cp -a "${HEAVY_TOK}/." "$STAGE/heavy_ai/tokenizer/"
LEN_ARGS=()
EDGE_LEN="${AI_LITE_MAX_LENGTH_EDGE:-${AI_LITE_MAX_LENGTH:-}}"
[[ -z $EDGE_LEN ]] || LEN_ARGS+=(--max-length-edge "$EDGE_LEN")
[[ -z ${AI_LITE_MAX_LENGTH_HEAVY:-} ]] || LEN_ARGS+=(--max-length-heavy "$AI_LITE_MAX_LENGTH_HEAVY")
if ! python3 -I "$ROOT/ai-lite/scripts/check-onnx-input-length.py" "$STAGE" "${LEN_ARGS[@]}"; then
  echo "refused: $PROFILE weights do not match the token lengths ai-lite sends; $DEST left unchanged" >&2
  exit 1
fi
rm -rf "$DEST/edge_ai" "$DEST/heavy_ai"
mv "$STAGE/edge_ai" "$STAGE/heavy_ai" "$DEST/"

echo "staged ai-lite weights ($PROFILE) → $DEST"
du -h "$DEST/edge_ai/model.onnx" "$DEST/heavy_ai/model.onnx"

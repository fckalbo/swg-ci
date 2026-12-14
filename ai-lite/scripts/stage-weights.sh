#!/usr/bin/env bash
# Stage ai-lite ONNX + tokenizers into a host weights dir. Never commits weights.
# Default profile: DistilBERT INT8 edge + DeBERTa fp32 heavy (PLANED 23).
# Keep3 rollback: AI_LITE_PROFILE=keep3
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

mkdir -p "$DEST/edge_ai/tokenizer" "$DEST/heavy_ai/tokenizer"
install -m 644 "$EDGE_ONNX" "$DEST/edge_ai/model.onnx"
install -m 644 "$HEAVY_ONNX" "$DEST/heavy_ai/model.onnx"
cp -a "${EDGE_TOK}/." "$DEST/edge_ai/tokenizer/"
cp -a "${HEAVY_TOK}/." "$DEST/heavy_ai/tokenizer/"

echo "staged ai-lite weights ($PROFILE) → $DEST"
du -h "$DEST/edge_ai/model.onnx" "$DEST/heavy_ai/model.onnx"

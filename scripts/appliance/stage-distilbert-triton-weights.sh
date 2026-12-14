#!/usr/bin/env bash
# Copy DistilBERT URL + DeBERTa page checkpoints into Triton model_files.
# Weights are git-ignored. Run on the appliance (or with ROOT pointing at a checkout
# that has ai-lite-workspace/retrain-2026-11-10/ckpts). Backs up today's model_files
# to ROLLBACK_DIR. Never prints secrets.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="${DISTILBERT_CKPT_SRC:-$ROOT/ai-lite-workspace/retrain-2026-11-10/ckpts}"
MODELS="${SWG_MODELS_ROOT:-$ROOT/models}"
ROLLBACK="${ROLLBACK_DIR:-/var/lib/amastan/model-rollback-keep3}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

EDGE_CKPT="${SRC}/url"
HEAVY_CKPT="${SRC}/page"
EDGE_DEST="${MODELS}/edge_ai/1/model_files"
HEAVY_DEST="${MODELS}/heavy_ai/1/model_files"

[[ -f "${EDGE_CKPT}/model.safetensors" ]] || { echo "missing ${EDGE_CKPT}/model.safetensors" >&2; exit 1; }
[[ -f "${HEAVY_CKPT}/model.safetensors" ]] || { echo "missing ${HEAVY_CKPT}/model.safetensors" >&2; exit 1; }
[[ -d "$EDGE_DEST" ]] || { echo "missing $EDGE_DEST" >&2; exit 1; }
[[ -d "$HEAVY_DEST" ]] || { echo "missing $HEAVY_DEST" >&2; exit 1; }

mkdir -p "${ROLLBACK}/edge_ai/${STAMP}" "${ROLLBACK}/heavy_ai/${STAMP}"
cp -a "${EDGE_DEST}/." "${ROLLBACK}/edge_ai/${STAMP}/"
cp -a "${HEAVY_DEST}/." "${ROLLBACK}/heavy_ai/${STAMP}/"

# Replace checkpoint files only; keep Triton model.py / config.pbtxt.
find "$EDGE_DEST" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
find "$HEAVY_DEST" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
cp -a "${EDGE_CKPT}/." "$EDGE_DEST/"
cp -a "${HEAVY_CKPT}/." "$HEAVY_DEST/"
chmod -R a+rX "$EDGE_DEST" "$HEAVY_DEST"

echo "staged DistilBERT edge + DeBERTa page into $MODELS"
echo "rollback copy: $ROLLBACK/{edge_ai,heavy_ai}/$STAMP"
ls -l "$EDGE_DEST/model.safetensors" "$HEAVY_DEST/model.safetensors"

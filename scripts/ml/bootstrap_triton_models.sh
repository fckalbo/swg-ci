#!/usr/bin/env bash
# Download Triton edge_ai + heavy_ai model weights if missing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

EDGE_DIR="models/edge_ai/1/model_files"
HEAVY_DIR="models/heavy_ai/1/model_files"

has_weights() {
  local d="$1"
  [[ -f "$d/pytorch_model.bin" || -f "$d/model.safetensors" ]] && [[ -f "$d/config.json" ]]
}

need_edge=0
need_heavy=0
has_weights "$EDGE_DIR" || need_edge=1
has_weights "$HEAVY_DIR" || need_heavy=1

if [[ "$need_edge" -eq 0 && "$need_heavy" -eq 0 ]]; then
  echo "bootstrap_triton_models: weights already present"
  exit 0
fi

if ! python3 -c "import transformers" 2>/dev/null; then
  echo "bootstrap_triton_models: host lacks transformers; using triton image"
  py() {
    docker run --rm \
      -v "$ROOT:/workspace" \
      -w /workspace \
      swg-project-triton:latest \
      python3 "$@"
  }
else
  py() { python3 "$@"; }
fi

if [[ "$need_edge" -eq 1 ]]; then
  echo "==> Download edge_ai (bert-finetuned-phishing)"
  py scripts/ml/download_edge.py
fi

if [[ "$need_heavy" -eq 1 ]]; then
  echo "==> Download heavy_ai (deberta-v3-base)"
  py scripts/ml/download_deberta.py
fi

echo "bootstrap_triton_models: done"

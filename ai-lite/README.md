# ai-lite

CPU ONNX Runtime stand-in for Triton’s HTTP v2 subset used by `classifier_ml.call_triton`:

- `GET /v2/health/ready`
- `GET /v2/models/{edge_ai|heavy_ai}/ready`
- `POST /v2/models/{edge_ai|heavy_ai}/infer`

**Models (default):** DistilBERT INT8 URL (`edge_ai`) + DeBERTa-v3 **fp32** page (`heavy_ai`). Do not stage DeBERTa INT8 (broken). Keep3 rollback: `AI_LITE_PROFILE=keep3`.  
**Weights are not in git.** Stage them with `scripts/stage-weights.sh` from `ai-lite-workspace/retrain-2026-11-10/onnx/` (git-ignored), then mount the staged directory at `/models`.

**Ready means "can score" (W6F-AI-WEIGHTS).** At start ai-lite runs one real inference per model at the length it sends (`edge_ai` 128 tokens, `heavy_ai` 256; `DEFAULT_MAX_LENGTH` in `app/inference.py`). A model that cannot (for example the keep3 page model, fixed at 128 tokens) is not ready: `/v2/health/ready` and `/v2/models/<name>/ready` answer 503 with the reason. Nothing shortens the input to fit the model. `scripts/stage-weights.sh` and the image build (`build-qcow2.sh`) refuse weights whose ONNX input length differs, using `scripts/check-onnx-input-length.py` (Python standard library only). Keep3 therefore needs `AI_LITE_MAX_LENGTH_HEAVY=128` at run time, which no shipped layout sets.

**Page-model calls are bounded.** At most `AI_LITE_HEAVY_CONCURRENCY` (default 2) `heavy_ai` runs at once; a call waits up to `AI_LITE_HEAVY_WAIT_SEC` (default 4 s) for a slot, then answers **429** with the reason and the marker `"reason": "ai_busy"` (capacity, not a failure: the sidecar counts only such a 429 as `ai_busy`, any other 429 as a failure; keeps its fail-closed verdict, does not open its breaker, and the `AiPageModelBusy` warning shows it). The wait holds no thread, so `edge_ai` calls are not delayed behind waiting page calls. Metrics: `ai_lite_heavy_wait_seconds`, `ai_lite_heavy_wait_timeouts_total`.

```bash
./ai-lite/scripts/stage-weights.sh /var/lib/amastan/ai-lite-weights
# rollback: AI_LITE_PROFILE=keep3 ./ai-lite/scripts/stage-weights.sh /var/lib/amastan/ai-lite-weights
docker build -t swg-project-ai-lite:latest -f ai-lite/Dockerfile ai-lite
docker run --rm -p 8000:8000 \
  -v /var/lib/amastan/ai-lite-weights:/models:ro \
  swg-project-ai-lite:latest
```

Lite layout (`compose/layout/lite.yml`) swaps the `triton` service to this image and mounts `${AI_LITE_WEIGHTS_HOST:-./var/ai-lite-weights}`.

## Retraining (PLANED 23 — laptop GPU, no deploy)

Training code lives in `ai-lite/train/`. Weights and JSONL splits stay in the git-ignored workspace `ai-lite-workspace/retrain-2026-11-10/`. Do not commit `.onnx` / `.safetensors`. Do not point this at the live appliance.

```bash
# workspace venv already has torch+CUDA (created for A2)
source /home/odinzero/Documents/rest/swgProject/ai-lite-workspace/venv/bin/activate
cd ai-lite
python -m pytest tests -q
python -m train.fetch_feeds
python -m train.dataset_build
python -m train.train_url
python -m train.export_onnx --which url
python -m train.calibrate
python -m train.train_page
python -m train.export_onnx --which page
python -m train.eval_models
# or: python -m train
```

Documented inputs (missing → exit 2, no secret-folder search):

| What | Path |
|------|------|
| Workspace | `ai-lite-workspace/` |
| DistilBERT (new URL model) | `ai-lite-workspace/hf/distilbert__distilbert-base-uncased/` |
| DeBERTa-v3 (new page model) | `ai-lite-workspace/hf/microsoft__deberta-v3-base/` |
| URL/HTML corpus | `ai-lite-workspace/hf/ealvaradob__phishing-dataset/` |
| Tranco 1M + beds | `ai-lite-workspace/bench/corpora/` |
| Today's keep3 ONNX | `ai-lite-workspace/onnx/edge_ai/edge_ai_int8_selective_keep3_L128.onnx` |

Evaluation write-up: `docs/audits/ai-retrain-2026-11-10/report.md`. Integration is a plan only — this slice does not change `classifier*.py`, Wasm, D14, or compose.

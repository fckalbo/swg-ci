# `ai-lite/train` — PLANED 23 retraining harness

Laptop GPU only. Weights and JSONL stay under git-ignored
`ai-lite-workspace/retrain-2026-11-10/`. Do not deploy from here.

See `docs/audits/ai-retrain-2026-11-10/report.md`.

```bash
source /home/odinzero/Documents/rest/swgProject/ai-lite-workspace/venv/bin/activate
cd ai-lite
python -m pytest tests/test_url_normalize.py tests/test_domain_split.py \
  tests/test_page_features.py tests/test_threshold.py -q
python -m train   # fetch → dataset → train URL+page → export → eval
```

`ensure_local_corpora()` exits 2 with the missing path if a documented
asset is absent. It does not search secret folders.

**Known export issue:** DeBERTa-v3 dynamic INT8 does not match PyTorch
(phishing scores collapse). Stage URL DistilBERT INT8; stage page **fp32**
ONNX (`model_fp32.onnx`) until a working quant recipe exists.

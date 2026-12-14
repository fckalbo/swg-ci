# Phase 4 — DLP body tap + async upload session kill

**Date:** 2026-06-28  
**Gate run:** *(filled after deploy)*

## Changes applied

| Component | Change |
|-----------|--------|
| `sidecar/app/dlp_tap_routes.py` | **`POST /dlp/tap/chunk`** — pattern scan on first upload chunk (service JWT) |
| `sidecar/app/main.py` | Register DLP tap router |
| `my-wasm-filter/src/lib.rs` | **`on_http_request_body`** taps first 4 KiB async; **`upload_verify_kill`** on async classify/DLP block |
| `my-wasm-filter/src/policy_snapshot.rs` | Plugin flags **`upload_body_tap`**, **`upload_verify_kill`** (default true) |
| Metrics | `swg_wasm_upload_body_tap_total`, `swg_wasm_upload_async_block_kill_total`, `swg_wasm_dlp_tap_block_kill_total` |

## Security model (fail_open=false uploads)

```text
Upload headers → async /classify/fast + Action::Continue
First body chunk → async /dlp/tap/chunk (non-blocking)
Async BLOCK from classify or DLP → Wasm send_http_response(403) (session kill)
Tap/classify errors → upload continues (no silent fail-open on sidecar down for metadata)
```

- **L1 block** still applies before body flows.
- **DLP tap** uses built-in pattern scan only (no Triton); violations logged to `dlp_events`.
- **Session kill** is in-filter (Envoy resets downstream stream); no admin API round-trip.

## Verify

```bash
PHASE=4 USER_LEVELS="50 100 200" ./scripts/load-test/lab-classify-phase-gate.sh
```

## Next: Phase 5

- Upload ≥95% @ 200 workers tuning
- Soak/failover tests, prod checklist, git push

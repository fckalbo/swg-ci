# Edge Policy — Dual-Index CDN Architecture (Phase P0–P1.5)

**Last updated:** 2026-06-02

## Problem: Dynamic CDN Shard Failures

YouTube and similar vendors terminate media on **infinite per-session hostnames** (`rr4---sn-xyz.googlevideo.com`). A classic SWG that relies on:

- **Exact hostname sets** (Redis / Tranco imports), and  
- **Bloom filters** over those exact strings  

cannot enumerate every shard. During pilot soak tests we observed **18× HTTP 403** on `*.googlevideo.com` `/videoplayback` while the player shell loaded — video stalled despite a healthy gateway.

Root cause: policy treated unknown shards as unlisted → block or mis-classify before ML could run.

## Solution: Dual-Index Strategy

| Index | Layer | Data structure | Purpose |
|-------|-------|----------------|---------|
| **Exact + Bloom** | L1 Wasm + L2 Python | Sorted domain sets, Bloom bits | Tranco-scale allow/block, known static hosts |
| **Suffix table** | L1 Wasm (inline) + L2 Python (disk) | `swg-suffix-v1` binary matrix | Infinite `*.googlevideo.com`-style shards |

Both indexes share the same **Three-Class CDN Governance** model.

---

## Three-Class CDN Governance

| Class | Config | L1 Wasm | L2 Sidecar | Example zones |
|-------|--------|---------|------------|---------------|
| **DEDICATED** | `CDN_DEDICATED_SUFFIXES` | Suffix → **Allow** (enforce) | Suffix → allow, skip ML | `googlevideo.com`, `ytimg.com`, `gstatic.com` |
| **TENANT** | Redis `swg:active_wildcard_bases` | Suffix → **Allow** | Suffix → allow | Operator-approved tenant wildcards |
| **SHARED** | `CDN_SHARED_SUFFIXES` | Suffix → **Miss** (surveillance) | Suffix → no auto-allow | Multi-tenant CDNs (`cloudfront.net`, `fastly.net`, …) |

**SHARED** zones never receive blanket suffix allow — they fall through to ML / threat pipelines.

---

## L1 Hot Path (Envoy Wasm)

**Location:** `my-wasm-filter/src/policy_snapshot.rs`, `my-wasm-filter/src/lib.rs`

1. **`on_configure`** — Parses Envoy plugin JSON. Inner `policy_bundle` JSON carries `version` + `suffix_b64`.
2. **Base64 decode** → `SuffixTable::from_bytes` (zero per-entry heap strings; one `Vec<u8>` backing store).
3. **Lookup order** (`lookup_l1`): block suffix → block exact/bloom → allow suffix (DEDICATED/TENANT only) → allow exact/bloom → **Miss**.
4. **CONNECT tunnels** — AI inspection bypass preserved; suffix probe logs `swg_l1_suffix_hit … connect=true` for observability.
5. **Miss** — Async `POST /classify` to sidecar (L2/L3).

**Wire format (`swg-suffix-v1`):** 32-byte header (`SWGSUF1\0`), sorted 8-byte index entries, ASCII suffix payload. Lookup: right-to-left **dot-boundary** walk + binary search (Rust + Python implementations aligned).

**No disk I/O on wasm32:** `try_load_from_dir` is a stub; policy arrives only via plugin configuration.

---

## L2 Control Plane (Python Sidecar)

**Location:** `sidecar/app/edge_policy/`

| Module | Role |
|--------|------|
| `suffix_compiler.py` | PSL gate (`tldextract`), merge static + Redis rules, emit `*.suffix.bin` |
| `suffix_table.py` | Load artifact, L2 `lookup()` for `policy/service.py` |
| `suffix_rules.py` | `CDN_DEDICATED_SUFFIXES`, `CDN_SHARED_SUFFIXES`, tenant wildcards |
| `snapshot_builder.py` | Redis → bloom + exact + suffix; atomic `current.json` |
| `wasm_bundle.py` | Build `wasm_plugin_config.json` with inline Base64 bundle |
| `wasm_envoy_patch.py` | Patch `listeners.yaml`, drain Envoy admins |

**L2 evaluate order:** block suffix → allow suffix (DEDICATED/TENANT) → existing lists / ML. **SHARED** suffix matches do not short-circuit to allow.

---

## Control Loop Automation (Phase 1.5)

End of `build_edge_policy_snapshot()`:

```
write_wasm_plugin_config()
    → apply_wasm_plugin_envoy_patch()
        → patch-envoy-wasm-plugin-config.sh (ENVOY_PATCH_NO_RESTART=1 in-container)
        → Python inline YAML patch (listeners.yaml Wasm `value: |` line)
        → trigger_envoy_policy_reload() (POST /drain_listeners on ENVOY_ADMIN_URLS)
```

Envoy **LDS** (`path_config_source` → `/etc/envoy/dynamic/listeners.yaml`) picks up the new inline bundle; Wasm logs:

```text
Loaded plugin policy bundle v<version> suffix_rules=<n>
Wasm policy snapshot ready v<version> (L1 active, plugin bundle suffix rules loaded)
```

**HA sidecar env:** `LISTENERS_YAML_PATH`, `ENVOY_ADMIN_URLS`, `EDGE_POLICY_AUTO_PATCH_WASM`, `EDGE_POLICY_PATCH_SCRIPT=/app/scripts/runtime/patch-envoy-wasm-plugin-config.sh`.

---

## Validation

| Command | Purpose |
|---------|---------|
| `make browser-proxy-media-validation` | Multi-URL Playwright soak + Envoy trace merge |
| `POST /admin/edge-policy/rebuild?sync=true` | Force snapshot + auto-patch |
| `./scripts/runtime/patch-envoy-wasm-plugin-config.sh` | Manual patch (+ Docker restart on host) |

**Soak report:** `browser-e2e-results/validation_report.json` (gitignored screenshots; committed summary at `docs/reports/edge_policy_soak_validation.json`).

**Sprint HTML:** `docs/reports/edge_policy_stabilization_summary.html`

---

## Before vs After (Pilot)

| Metric | Before (P0 gap) | After (P1.5) |
|--------|-----------------|--------------|
| YouTube `googlevideo` 403s | 18 | **0** |
| Video `playing` | false / intermittent | **true** (~19s soak) |
| Wasm configure | `wasm32: skipping disk` | Inline bundle loaded |
| Manual Envoy patch | Required | **Automated** on snapshot build |

---

## Related Paths

- Wasm filter: `my-wasm-filter/`
- Snapshot volume: `EDGE_POLICY_DIR` → `edge_policy_data` Compose volume
- Dynamic listeners: `config/dynamic/listeners.yaml` (from `sidecar/app/templates/listeners.yaml.j2`)
- Decision funnel: `docsV2/decision-map.mermaid`

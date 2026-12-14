# OPA (M3 PR9)

Readable-policy sensor. **Compose-internal only** — never publish `:8181` to host/LAN / `0.0.0.0`.

| Item | Lab value |
|------|-----------|
| Image | `openpolicyagent/opa` |
| Listen | compose DNS `opa:8181` |
| Flag | `FF_OPA_ENABLED` (default false → honesty `not_configured`) |
| Facade | Sidecar `POST /api/v1/opa/evaluate` — Wasm/Admin never call OPA directly |

Must-nots: no Headscale; no Windows agent change; `/ready` independent of OPA.

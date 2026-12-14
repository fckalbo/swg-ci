# `src/shared/lib`

## Metrics & Prometheus

**Direct Prometheus queries from the browser are forbidden.** Prometheus is not an application API; exposing it to browsers complicates authz, enables expensive PromQL, and increases SSRF risk.

All metrics for this console must come through a **backend proxy** (BFF or extended sidecar API): authenticated, allowlisted, rate-limited.

The Axios instance in `api.js` targets `VITE_API_BASE_URL` for that layer.

## Validation

`schemas.js` will hold **Zod** schemas for API responses (Phase 2+) so JSON is validated before render, reducing XSS / data-poisoning from unexpected fields.

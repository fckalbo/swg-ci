# AI-SWG Admin UI

React + Vite operator console: **TanStack Query**, **Tremor**, **React Flow**, **Axios** → sidecar **`/api/dashboard/*`** (no Prometheus in the browser).

## Dev setup

```bash
cd /home/odinzero/Documents/GitHub/swg-project/admin-ui
npm install
```

### Sign-in

The console supports:

- **OIDC login** (Keycloak or another OpenID provider) via `/callback`
- **Local sidecar login** (`POST /api/auth/login`) for dev fallback

In both cases, the sidecar validates credentials and issues either an **HttpOnly session cookie** (local login, default) or an OIDC access token held in memory for Bearer `/admin` calls.

1. Ensure the sidecar has **`config/jwt/private.pem`** (signing) and **`config/jwt/public.pem`** (verification), matching `JWT_*_KEY_PATH` env vars if you override them.
2. On first start, Mongo is bootstrapped with `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH` as a **superadmin** (see `docs/ENTERPRISE_FEATURES.md`).
3. Run `npm run dev`, open the app, and sign in at **`/login`** with that username/password.

For token refresh without retyping the password, the API also accepts `{ "existing_jwt": "…" }` on the same login endpoint.

### OIDC env

Set these in the admin-ui environment when using external identity:

- `VITE_OIDC_AUTHORITY` (optional; if **unset**, discovery tries **8090** then **8080** via same-origin `/__oidc_probe/:port/...` in **`npm run dev`** / **`vite preview`** so the browser avoids **CORS**. Host **8090** is Keycloak in unified compose; **8080** is often Envoy or HAProxy and must not be used for OIDC discovery. Set `VITE_OIDC_AUTHORITY=http://localhost:8090/realms/ai-swg` to lock issuer.)
- `VITE_OIDC_CLIENT_ID` (default `admin-ui`)
- `VITE_OIDC_REDIRECT_URI` (default `${window.location.origin}/callback`)
- `VITE_OIDC_POST_LOGOUT_REDIRECT_URI` (default `${window.location.origin}/login`)
- `VITE_OIDC_SCOPE` (default `openid profile email`)

### Run

```bash
npm run dev
```

Laptop Vite **`npm run dev`** → **http://localhost:5173** is **not** the appliance operator path. Live Admin UI is management `:8080`.

Vite proxies **`/api`** and **`/admin`** → **`VITE_SIDECAR_PROXY_TARGET`**. HA appliance sidecar is **`http://127.0.0.1:8010`**. Default **`:8000`** is leftover Community / laptop single-plane — do not treat it as enroll, Admin UI, or the public URL (see **`admin-ui/.env.example`**).

## Rebuild sidecar after backend changes

From repo root (example HA compose):

```bash
docker compose -f compose/archive/docker-compose.ha.yml build sidecar-a sidecar-b
docker compose -f compose/archive/docker-compose.ha.yml up -d sidecar-a sidecar-b
```

Or rebuild all services if dependencies changed:

```bash
docker compose -f compose/archive/docker-compose.ha.yml up -d --build
```

New endpoints:

- `GET /api/dashboard/metrics` — Mongo + Redis aggregates (JWT + `auditor`).
- `GET /api/dashboard/health-details` — HA / dependency probes (JWT + `auditor`).
- `GET /api/dashboard/operations` — Threat feed, offline queue, learner, leader lock, SIEM mirrors, inference slots, Redis/Mongo stats (JWT + `auditor`).
- `GET /api/dashboard/runtime-errors` — BFF snapshot of `swg_*` error counters (JWT + `auditor`).
- `GET/POST /admin/scripts/*` — Allow-listed script runner (JWT + **`superadmin`** only); set sidecar `SCRIPTS_ROOT` to repo root for real runs.

Optional env on **sidecar** for health probe URLs (defaults match Docker service names):

- `DASHBOARD_ENVOY_A_ADMIN`, `DASHBOARD_ENVOY_B_ADMIN`, `DASHBOARD_HAPROXY_URL`
- `DASHBOARD_SIDECAR_A_HEALTH`, `DASHBOARD_SIDECAR_B_HEALTH`

## Project layout

- `src/app/` — Router, QueryClient, Auth stub, error boundary
- `src/features/dashboard/` — NOC page, `api/useMetrics.js`, `api/useHealth.js`, topology + metric grid
- `src/features/policies/` — Policy manager (whitelist / blocklist / overrides) → `/admin/*`
- `src/features/audit/` — Audit log → `GET /admin/audit`
- `src/features/health/` — Service cards + Grafana iframe (`VITE_GRAFANA_*` in `.env.example`)
- `src/features/scripts/` — Superadmin **Scripts & tools** page (`/scripts`)
- `src/shared/lib/adminApi.js` — Admin REST helpers (same Axios + JWT as dashboard), including wildcards, SNI bypass, and learner trigger
- `src/shared/lib/` — Axios client, Zod placeholder, README (no Prometheus rule)

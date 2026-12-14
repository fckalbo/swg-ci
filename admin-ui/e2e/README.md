# Admin UI E2E

## API RBAC tests (`rbac-api.spec.ts`)

These tests call the **sidecar Admin API** over HTTP. They do **not** launch Chromium, so `playwright install` is optional.

### 1. Start the sidecar

**Single profile** (port **8000** on the host):

```bash
cd ..   # repo root
docker compose --profile single up -d sidecar
curl -fsS http://127.0.0.1:8000/health
```

**HA profile** (sidecar-a on **8010**):

```bash
docker compose --profile ha up -d sidecar-a
curl -fsS http://127.0.0.1:8010/health
```

### 2. Run tests

```bash
cd admin-ui
npm install
E2E_SIDECAR_URL=http://127.0.0.1:8000 npm run e2e
# HA:
E2E_SIDECAR_URL=http://127.0.0.1:8010 npm run e2e
```

JWT signing uses `config/jwt/*.pem.example` via `scripts/identity/e2e_mint_admin_jwts.py`.

### Browser install (UI tests only)

Playwright may not ship browsers for very new Ubuntu releases. If you add real browser tests later:

```bash
npm run e2e:install-browsers
```

That uses `PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu24.04-x64` as a workaround on Ubuntu 26.04.

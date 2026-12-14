## Current lab docs (2026-10-25)

Live runtime is the **dual-home HA appliance** (management vs data roles). Community single-plane `:8000` is not this path.

- **Plane map:** [docs/README.md](docs/README.md) · skill `.cursor/skills/appliance-canonical-ip/SKILL.md`
- **User manual:** [docs/manuals/USER-MANUAL.md](docs/manuals/USER-MANUAL.md)
- **Admin manual:** [docs/manuals/ADMIN-MANUAL.md](docs/manuals/ADMIN-MANUAL.md)
- **Access / dual-home:** [docs/FABLE-ACCESS-AND-SETUP.md](docs/FABLE-ACCESS-AND-SETUP.md)
- Older doc trees live under `docs/archive/` (do not use for ops).

---

## Install paths

| Path | Command | Notes |
|------|---------|--------|
| **Lab / commercial HA (this wave)** | `./scripts/appliance/deploy-lab-appliance-ha.sh` | Dual-home appliance. Resolve `SWG_MGMT_IP` / `SWG_DATA_IP`. |
| **Community sku-25 (not this HA lab)** | `./scripts/ops/up-oss-stack.sh` | Single-node sealed path; Admin API may be loopback `:8000` **inside** that SKU only. Not the live enroll/admin URL. See [docs/ops/capacity-packs.md](docs/ops/capacity-packs.md). |

```bash
./scripts/ops/up-oss-stack.sh              # full OSS
./scripts/ops/verify-oss-stack.sh          # health gate
./scripts/appliance/deploy-lab-appliance-ha.sh   # HA only
```

# AI Secure Web Gateway (AI-SWG)

**Self-hosted HTTPS proxy with multi-tier AI classification (Triton + Milvus), OIDC admin console, immutable audit, appeals, and full observability — runnable on one machine via Docker Compose.**

[![CI](https://github.com/Kabdi-Kalboddine/swg-project/actions/workflows/test.yml/badge.svg)](https://github.com/Kabdi-Kalboddine/swg-project/actions/workflows/test.yml)
[![Security SAST](https://github.com/Kabdi-Kalboddine/swg-project/actions/workflows/security-sast.yml/badge.svg)](https://github.com/Kabdi-Kalboddine/swg-project/actions/workflows/security-sast.yml)
[![Coverage](https://img.shields.io/badge/sidecar%20coverage-%E2%89%A570%25-brightgreen)](docs/archive/docsV2-superseded/COVERAGE_REPORT.md)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary-red.svg)](LICENSE)

**Copyright © 2026 OdinZero** — not MIT. Use requires a **Free Trial**, **Pilot**, or **Enterprise** license pack. See [License](#license--commercial-packs) below.

---

## Delivery readiness (June 2026)

**Status: ready for controlled pilot handoff** — lab UAT complete, production gate green locally; deploy with prod compose before external exposure.

| Artifact | Purpose |
|----------|---------|
| [docs/archive/delivery-artifacts/delivery_overview.html](docs/archive/delivery-artifacts/delivery_overview.html) | Executive overview + architecture + feature matrix (static HTML) |
| [docs/archive/delivery-artifacts/delivery_test_report.html](docs/archive/delivery-artifacts/delivery_test_report.html) | User + sysadmin persona test results (static HTML) |
| [docs/archive/audits/live_user_sysadmin_audit.md](docs/archive/audits/live_user_sysadmin_audit.md) | Canonical persona audit (Markdown source) |
| [docs/archive/delivery-artifacts/html_audit_report/index.html](docs/archive/delivery-artifacts/html_audit_report/index.html) | Visual UAT — 10 admin/user screenshots |
| [docs/archive/audits/docs-audit/ultimate_code_review_ledger_2026-06-07.md](docs/archive/audits/docs-audit/ultimate_code_review_ledger_2026-06-07.md) | June 2026 review ledger |
| [docs-portal/](docs-portal/) | Interactive architecture hub + 306-finding ledger (`:5180`) |

**Re-verify before handoff (resource-safe — avoids freezing the host):**

```bash
./scripts/archive/delivery-audit/run_delivery_verification.sh
```

That script recreates sidecar workers (`-w 2`, `2g`), pauses optional heavy containers during pytest, runs `production-gate`, persona audit, category seed, and Bandit — then regenerates delivery HTML.

**Manual gates (stack must be healthy):**

```bash
make production-gate          # repo: pytest subset + cargo + wasm + compose
make p0-gate                  # live: gateway, classify, appeals
./scripts/ops/test-appeal-e2e.sh  # appeal flow via HAProxy
```

**Do not run together on one laptop:** full HA stack + `pytest sidecar/tests` (596 tests) + IDE — use `run_delivery_verification.sh` or stop the stack first.

---

## Hardened Secure Web Gateway Platform

Welcome to the **AI-SWG docs portal** — a developer-facing showcase for our hardened proxy stack: architecture diagrams, the **306-bug audit ledger**, and an integrated **Support the Dev** page for teams running this gateway in production.

| | |
|---|---|
| **Run locally** | `./scripts/archive/delivery-audit/start-docs.sh` or `cd docs-portal && npm run dev` → [http://localhost:5180](http://localhost:5180) |
| **Architecture** | Proxy-Wasm L1 filtering → sidecar `/classify` → allow \| block \| RBI ([`/architecture`](docs-portal/README.md)) |
| **306-bug ledger** | Five audit layers — Wasm/runtime (78), data-plane auth (18), SNI bypass & HA (54), audit chain & SIEM (44), tenant isolation & E2E RBAC (42) |
| **Support the Dev** | Coffee tiers on **http://localhost:5180/support** — if this gateway powers your infrastructure, consider [fueling the hardening sprint](docs-portal/README.md). |

Full portal guide: **[docs-portal/README.md](docs-portal/README.md)**

---

## What this is

AI-SWG sits in front of user web traffic (explicit **direct** proxy on the data plane; PAC is not the live Windows path):

```text
Browser → HAProxy → Envoy + Wasm → Sidecar (/classify) → allow | block | RBI
```

- **Fast path:** whitelist, blocklist, overrides, Redis cache — sub-ms to low ms in sidecar.
- **Slow path:** Triton edge/heavy models, Milvus similarity, optional page fetch — hundreds of ms to seconds.

**Positioning:** auditable **web-only** pilot gateway for private cloud — not a full Zscaler/Netskope SSE replacement.

**Documentation index:** [docs/README.md](docs/README.md) · **Access / planes:** [docs/FABLE-ACCESS-AND-SETUP.md](docs/FABLE-ACCESS-AND-SETUP.md)

---

## Production pilot (required before external exposure)

For any deployment reachable outside a lab network, use the production env template and the **appliance** compose profile:

```bash
cp config/pilot.production.env.example .env
# Edit APPEAL_BASE_URL, passwords, SLACK_WEBHOOK_URL, and other secrets
./scripts/appliance/deploy-lab-appliance-ha.sh   # profile appliance — see docs/COMPOSE-STACKS.md
make production-gate                   # pytest + cargo test + wasm shadow check (before go-live)
```

**Single-machine dev** (one Envoy + one sidecar): `make stack-root` with profile `single`.

**Phase 1-H production env (in `config/pilot.production.env.example` and `.env.example`):**

| Variable | Default | Purpose |
|----------|---------|---------|
| `CLASSIFY_CACHE_TTL_SECONDS` | `3600` (max 1h) | Redis `SETEX` on classify score cache; stale entries expire without manual scan |
| `TRUST_PROXY_CLIENT_IP` | `false` | When `false`, rate limits use TCP peer only (XFF ignored — anti-spoof) |
| `TRUSTED_PROXY_IPS` | *(empty)* | Comma-separated Envoy/HAProxy peers; required when `TRUST_PROXY_CLIENT_IP=true` |
| `TRAFFIC_JANITOR_BATCH_SIZE` | `1000` | Mongo `requests` purge batch size (leader janitor) |
| `TRAFFIC_JANITOR_BATCH_PAUSE_SECONDS` | `0.1` | Sleep between full batches to limit DB write spikes |
| `TRAFFIC_RETENTION_DAYS` | `30` | Delete classify audit docs older than N days |

Behind Envoy, set `TRUST_PROXY_CLIENT_IP=true` and list proxy IPs so appeals/login IP limits see the real client (`x-envoy-external-address` or rightmost `X-Forwarded-For`). Edge policy snapshots use atomic `.tmp` + `os.replace` writes — see `sidecar/app/edge_policy/snapshot_builder.py`.

---

## Quick start (KVM lab appliance)

### Prerequisites

- Docker Engine + Compose v2
- GPU host recommended for Triton (edge + heavy models)
- ~16 GB+ RAM for full appliance profile (Milvus, etcd, MinIO, 4 sidecars)

### Clone and start

```bash
git clone https://github.com/Kabdi-Kalboddine/swg-project.git
cd swg-project

# Optional: copy env template (appeals URL, fail-open, Slack alerts)
cp .env.example .env
# Edit APPEAL_BASE_URL, SLACK_WEBHOOK_URL, GF_SECURITY_ADMIN_PASSWORD before any external exposure

./scripts/appliance/deploy-lab-appliance-ha.sh
./scripts/appliance/verify-appliance-health.sh
```

Blessed stack: profile **`appliance`** across four compose files — see [docs/COMPOSE-STACKS.md](docs/COMPOSE-STACKS.md).

**Single-node profile** (one Envoy + one sidecar; Keycloak on host **8090**):

```bash
make stack-root
```

Wait until services are **healthy**:

```bash
make stack-ps
./scripts/ops/health-check.sh    # optional curl sweep
```

### URLs (appliance profile — dual-home)

Roles, not one leftover IP. Lab examples (re-measure if DHCP moves): management `192.168.122.78`, data `192.168.122.79`. Resolve `SWG_MGMT_IP` / `SWG_DATA_IP`.

| What | Plane | URL / notes |
|------|-------|----------------|
| **User traffic** | data | `http://$SWG_DATA_IP:80` / `:443` — trust `certs/ca.crt`. Direct proxy, not PAC. |
| **Windows enroll / `/pilot/*`** | data | `http://$SWG_DATA_IP:8010` — never Community `:8000`, never management, never Admin UI. |
| **Sidecar on-box** | loopback | `http://127.0.0.1:8010` |
| **Wave B sidecar TLS** | data extra | `:8443` — HTTP `:8010` stays; do not flip enroll to TLS. |
| **Goblin RBI** | data | `https://$SWG_DATA_IP:4443` |
| **Admin UI** | management | `http://$SWG_MGMT_IP:8080` — not leftover Vite `:5173`. |
| **Grafana** | management | `http://$SWG_MGMT_IP:8080/grafana/` — leftover `:3001` is refused. |
| **Keycloak** | management | `http://$SWG_MGMT_IP:8090` — realm `ai-swg` |
| **Prometheus / Alertmanager** | management | `:9090` / `:9093` |
| **SSH** | management | `swg@$SWG_MGMT_IP` — data `:22` is closed. |

Laptop Vite (`npm run dev` → `:5173`) is **not** the appliance operator path.

Bootstrap Keycloak: `scripts/identity/keycloak_configure_ai_swg.py`.

**Pilot demo (stack must be up):**

```bash
make p0-gate
# or: ./scripts/ops/pilot-demo.sh
```

---

## Docker Compose profiles

One blessed lab stack: profile **`appliance`** — see [docs/COMPOSE-STACKS.md](docs/COMPOSE-STACKS.md).

| Profile | Purpose |
|---------|---------|
| `single` | One Envoy + one sidecar (dev laptop) |
| `appliance` | KVM lab appliance — HAProxy, dual Envoy, 4 sidecars, Redis Sentinel, observability |
| `gpu-metrics` | DCGM exporter (with appliance) |

Legacy profiles (`ha`, `ha-sp`, `ha-redundant`, `eval`) are archived — see [docs/archive/](docs/archive/).

**Always tear down before switching modes:**

```bash
make stack-down
```

Legacy compose overlays are in [compose/archive/](compose/archive/); **canonical** commands use profile `appliance` on `docker-compose.yml` (see `Makefile` and [scripts/README.md](scripts/README.md)).

---

## Features

| Area | Capability |
|------|------------|
| **Classification** | Wasm → `POST /classify`; Triton edge/heavy; Milvus similarity; optional page text |
| **Policy** | Whitelist, blocklist, overrides, wildcards (learner), tenant-scoped Redis keys |
| **Resilience** | Redis circuit breaker; `FAIL_OPEN` configurable; degraded headers |
| **Appeals** | Block page + `/appeal` route; admin review — `scripts/ops/test-appeal-e2e.sh` |
| **Identity** | JWT (RS256/ES256) + Keycloak OIDC; lab Active Directory via Admin GUI |
| **Admin UI** | React console: policies, traffic, logs (Loki BFF), health, appeals, network/DNS |
| **Audit** | Hash-chained admin audit |
| **SIEM** | Optional webhook forwarder — [docsV2/SIEM_INTEGRATION.md](docsV2/SIEM_INTEGRATION.md) |
| **DLP (V3)** | Streaming scanner, compliance console, PAN/PEM patterns — [docs/v3_dlp_technical_spec.md](docs/v3_dlp_technical_spec.md) |
| **Observability** | Prometheus, Grafana (7+ dashboards), Loki, Tempo, OTel, Alertmanager |
| **TLS** | Pilot CA + `cert-rotator` for Envoy leaf renewal |
| **Multi-tenancy** | Tenant id in JWT / `X-SWG-Tenant-Id` |

**Documented limitations (pilot):** CONNECT/WebSocket/static/SNI bypass; lab `.env` uses `FAIL_OPEN=false` and `WASM_FAIL_OPEN=false` (fail-closed); see `FAIL_OPEN_ON_DEGRADED` / `FAIL_OPEN_DEGRADED` for degraded classify; live SMTP ingress requires single-profile Envoy `:9025` (DLP module tested in-process). See [docsV2/RUNBOOK.md](docsV2/RUNBOOK.md).

---

## Architecture

**Elevator pitch:** Each URL flows through **L0** bypass → **L1** edge snapshot at Envoy → **L2** sidecar policy (lists, Tranco, cache) → **L3** AI triage (Triton/Milvus/RBI) only when unknown. Pilot keeps L1 in **shadow** (always hits L2); **enforce** skips the sidecar HTTP round trip on exact allow/block hits.

**Per-URL decision tree and live topology:** [docsV2/lab-classify-optimization/APPLIANCE-VM-TOPOLOGY.md](docsV2/lab-classify-optimization/APPLIANCE-VM-TOPOLOGY.md)

| Band | What it shows |
|------|----------------|
| **①** | Main user HTTPS path: Clients → HAProxy → Envoy → Sidecar pool → Redis/Mongo/Triton/Milvus |
| **②** | **L1** edge policy snapshots — shadow today; enforce target skips L2 on exact hits |
| **③** | Background workers on leader sidecar only |
| **④** | Admin UI + Keycloak (not on the classify hot path) |
| **⑤** | Prometheus, Grafana, Loki, Tempo, Alertmanager |
| **⑥** | Goblin RBI (L3 grey zone), cert rotator, optional firewall |

Also see:

- Data flows: [docsV2/DATA_FLOW.md](docsV2/DATA_FLOW.md)
- Phase 0–9 program: [docsV2/lab-classify-optimization/README.md](docsV2/lab-classify-optimization/README.md)
- Pilot client: `make pilot-client-desktop` → Firefox + PAC via noVNC :6080

---

## Documentation

**Start here:** [docs/README.md](docs/README.md)

| Document | Purpose |
|----------|---------|
| [docs/README.md](docs/README.md) | Dual-home plane map + docs index |
| [docs/COMPOSE-STACKS.md](docs/COMPOSE-STACKS.md) | Blessed Docker stack (profile `appliance`) |
| [docs/FABLE-ACCESS-AND-SETUP.md](docs/FABLE-ACCESS-AND-SETUP.md) | SSH, URLs, tunnels by plane |
| [docs/manuals/ADMIN-MANUAL.md](docs/manuals/ADMIN-MANUAL.md) | Operator manual |
| [docs/ops/CLI.md](docs/ops/CLI.md) | `swg-admin` on sidecar loopback `:8010` |
| [docs/archive/](docs/archive/) | Historical audits, agent handoffs, old `ha`/`eval` docs |

---

## CI / quality gates

GitHub Actions on push/PR to `main`:

| Job | What |
|-----|------|
| **sidecar-pytest** | `pytest` ≥70% coverage, `-m "not integration"` |
| **wasm-check** | `cargo check --target wasm32-unknown-unknown` |
| **admin-ui-build** | `npm ci`, `build`, `lint`, `vitest` |
| **compose-validate** | `single` and `appliance` profiles |
| **production-gate** | `make production-gate` — verify-p0-p1 + Wasm tests + shadow check |
| **docs-drift** | `docsV2` Markdown ↔ HTML sync |
| **security-sast** | Bandit (high severity) on `sidecar/app` |

**Run locally (match CI):**

```bash
# Python — use project venv
python3 -m venv .venv && .venv/bin/pip install -r sidecar/requirements-dev.txt
cp config/jwt/private.pem.example config/jwt/private.pem
cp config/jwt/public.pem.example config/jwt/public.pem
export PYTHONPATH="$(pwd)"
.venv/bin/python -m pytest sidecar/tests -q -m "not integration" --cov-fail-under=58

# Admin UI
cd admin-ui && npm ci && npm run build && npm run lint && npm run test

# Wasm
cd my-wasm-filter && cargo check --target wasm32-unknown-unknown

# Compose (appliance)
docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml \
  -f docker-compose.lab-appliance.yml -f docker-compose.appliance-data.yml --profile appliance config --quiet

# SAST
.venv/bin/pip install bandit && .venv/bin/bandit -r sidecar/app -lll -q
```

---

## Scripts (`scripts/`)

Index: [scripts/README.md](scripts/README.md) — scripts live in subfolders (`appliance/`, `load-test/`, `ops/`, …), not repo root.

| Script | Purpose |
|--------|---------|
| [scripts/appliance/deploy-lab-appliance-ha.sh](scripts/appliance/deploy-lab-appliance-ha.sh) | Deploy KVM lab appliance (profile `appliance`) |
| [scripts/appliance/verify-appliance-health.sh](scripts/appliance/verify-appliance-health.sh) | Post-deploy health probe |
| [scripts/load-test/lab-load-test-timed.sh](scripts/load-test/lab-load-test-timed.sh) | Timed mixed load + profiling |
| [scripts/ops/pilot-demo.sh](scripts/ops/pilot-demo.sh) | Full pilot demo (traffic, traces, appeals) |
| [scripts/ops/p0-pilot-gate.sh](scripts/ops/p0-pilot-gate.sh) | P0 verification gate (`make p0-gate`) |
| [scripts/ops/compose-teardown.sh](scripts/ops/compose-teardown.sh) | Tear down compose before profile switch |
| [scripts/ops/verify-observability.sh](scripts/ops/verify-observability.sh) | Grafana, Prometheus, Alertmanager smoke |
| [scripts/runtime/reload-envoy-listeners.sh](scripts/runtime/reload-envoy-listeners.sh) | Re-render HTTPS listeners + `/appeal` |
| [scripts/ops/test-appeal-e2e.sh](scripts/ops/test-appeal-e2e.sh) | Appeal E2E via gateway |
| [scripts/ops/trace_validation.sh](scripts/ops/trace_validation.sh) | Tempo trace check |
| [scripts/ops/health-check.sh](scripts/ops/health-check.sh) | Dependency health curls |
| [scripts/identity/keycloak_configure_ai_swg.py](scripts/identity/keycloak_configure_ai_swg.py) | Keycloak realm bootstrap |
| [scripts/identity/generate_jwt.py](scripts/identity/generate_jwt.py) | Mint lab JWT for admin/classify |
| [scripts/runtime/render-alertmanager-config.sh](scripts/runtime/render-alertmanager-config.sh) | Inject Slack webhook into Alertmanager |

Superadmin script runner in Admin UI maps to allowlisted scripts under `scripts/` — see `sidecar/app/admin_scripts.py`.

---

## JWT keys and `/classify` auth

### Keys (never commit live material)

- `config/jwt/private.pem` and `config/jwt/public.pem` are **gitignored**.
- For dev/CI, copy examples:

```bash
cp config/jwt/private.pem.example config/jwt/private.pem
cp config/jwt/public.pem.example config/jwt/public.pem
chmod 600 config/jwt/private.pem
```

Details: [config/jwt/README.md](config/jwt/README.md), [docsV2/IDENTITY.md](docsV2/IDENTITY.md).

### Token sources for `/classify`

`get_current_identity` accepts (in order):

1. JSON body field **`jwt_token`** (Envoy Wasm filter).
2. Header **`Authorization: Bearer <token>`**.
3. If missing and **`DEV_MODE=true`**, insecure dev tenant fallback (lab only).

Generate a lab token:

```bash
python3 scripts/identity/generate_jwt.py --sub admin --roles admin --tenant_id global
```

---

## Configuration

| File | Purpose |
|------|---------|
| [.env.example](.env.example) | Appeals URL, fail-open, cache TTL, proxy IP trust, janitor batches, Slack, Grafana password |
| [config/pilot.production.env.example](config/pilot.production.env.example) | Production template (`DEV_MODE=false`, rate limits, metrics auth) |
| [config/pilot.env.example](config/pilot.env.example) | Lab-oriented overrides (points at production template) |
| `sidecar/app/config.py` | Sidecar defaults (read env at startup) |

**Enforcement:** Edge Wasm `enforce` / `shadow` come from `config/dynamic/wasm_plugin_config.json` (not only README tables). `FAIL_OPEN` in `.env` controls sidecar/Wasm behavior when classify is unavailable — see [docsV2/customer-classification-paths-and-failopen.md](docsV2/customer-classification-paths-and-failopen.md).

**Production:** copy `config/pilot.production.env.example` → `.env`, set `DEV_MODE=false`, rotate Grafana/Keycloak passwords, use real CA or corporate PKI, consider `FAIL_OPEN=false` for strict tenants — [docsV2/customer-classification-paths-and-failopen.md](docsV2/customer-classification-paths-and-failopen.md). Do **not** enable `TRUST_PROXY_CLIENT_IP` unless traffic passes through listed proxies (prevents `X-Forwarded-For` rate-limit bypass).

---

## Repository layout

| Path | Contents |
|------|----------|
| `sidecar/` | FastAPI app, classifier, admin APIs, workers |
| `admin-ui/` | React operator console (Vite) |
| `docs-portal/` | Architecture hub, 306-bug ledger, Support the Dev page (Vite, port 5180) |
| `my-wasm-filter/` | Envoy Proxy-Wasm filter (Rust) |
| `config/` | Envoy, dynamic listeners, JWT examples, Promtail |
| `monitoring/` | Prometheus, Grafana, Alertmanager, Loki configs |
| `deploy/k8s/` | Kustomize starter manifests |
| `compose/archive/` | Legacy Docker Compose overlays (eval, vmware, ha shim) |
| `docs/` + `docsV2/` | Operations and audit documentation |
| `scripts/` | Role-based automation — see [scripts/README.md](scripts/README.md) |

---

## Performance notes

- **Fast path** (list/cache hit) is designed for low milliseconds in sidecar; total latency still includes HAProxy → Envoy → Wasm → HTTP to sidecar.
- **Heavy path** (ML + optional page fetch) dominates user-perceived delay — optimize triage so most URLs never enter it.
- Guide: [docs/archive/docsV2-superseded/performance-optimization-guide.md](docs/archive/docsV2-superseded/performance-optimization-guide.md)
- External load testing: use k6/Locust against the **gateway** URL; do not commit results to the repo (`benchmark-results/` is gitignored).

---

## Safety backlog

Engineering safety items: [docs/archive/root-duplicates/AUDIT.md](docs/archive/root-duplicates/AUDIT.md). Security reviews: [docs/archive/](docs/archive/).

---

## Future enhancements

Phase 2 planning (archived): [docs/archive/docsV2-superseded/phase2-architecture-roadmap.md](docs/archive/docsV2-superseded/phase2-architecture-roadmap.md)

- Email/API channel ingesters (reuse policy + classify core)
- Wasm bloom lookup + canary enforce rollout
- OIDC group → role mapping in admin UI
- K8s observability parity with Compose
- ACME / corporate PKI templates
- Optional per-tenant fail-closed mode

Ideas: [docs/archive/docsV2-superseded/docsV2-inner-archive/IDEAS_TO_CONSIDER.md](docs/archive/docsV2-superseded/docsV2-inner-archive/IDEAS_TO_CONSIDER.md)

---

## License & commercial packs

**AI-SWG is proprietary software — not open source, not MIT.**

| Pack | Purpose | Typical use |
|------|---------|-------------|
| **Free Trial** | Time-limited eval token (`SWG-LIC-v2`) | Lab, POC, internal testing — **no production use** |
| **Pilot** | Signed license with seat/endpoint limits | Controlled customer pilot on your infrastructure |
| **Enterprise** | Full feature pack + support terms | Production deployment (DLP, email filtering, shadow IT, fleet) |

**Activate a license:** Admin UI → **Settings → Billing**, or set `SWG_LICENSE_KEY` on the appliance. Runtime gates enforce expiry, seats, endpoints, and premium features (`sidecar/app/licensing/`).

**Request a trial or pack:** open a GitHub issue or contact via the repository — [Kabdi-Kalboddine/swg-project](https://github.com/Kabdi-Kalboddine/swg-project).

Full terms: [LICENSE](LICENSE) (Copyright © 2026 OdinZero. All rights reserved.)

Envoy, Triton, Milvus, Grafana, Prometheus, MongoDB, Redis, Keycloak, and other upstream marks belong to their respective owners.

---

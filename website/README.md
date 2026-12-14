# Amastan official website

Multi-language site (EN / FR / AR). Contact form uses Resend (Pages Function).

**Public Check URL demo is retired** (pages redirect to Pricing). The `/api/check-url*` and `/api/agent/*` Functions were removed from the site in November 2026; the only Function left is `/api/contact`. The sections below about the lab agent, the check-url mailbox and `AMASTAN_AGENT_TOKEN` describe the retired demo and no longer apply to the deployed site (`serve.py` still answers them locally).

## Contact email

The public contact address and default contact-form recipient are
`founder@amastansolution.com`. Configure Cloudflare Email Routing (or the
domain's mail provider) to deliver that address to an inbox the founder checks.
For the Pages Function, set the plain-text `CONTACT_TO` environment variable
to `founder@amastansolution.com` in every active environment; it overrides the
source default. `RESEND_API_KEY` remains a Pages secret and is used only by the
server-side contact function. Do not put API tokens or Resend keys in website
source files.

## Pages

| Page | Path |
|------|------|
| Home | `index.html` |
| Use cases | `use-cases.html` |
| Pilot | `pilot.html` |
| Features & roadmap | `features.html` |
| **Pricing & packs** | `capacity.html` |
| About | `about.html` |
| What is SWG | `what-is-swg.html` |
| Privacy | `privacy.html` |
| Check URL / verdict (redirect stubs) | `check-url.html`, `urls-checked.html`, `verdict.html` → Pricing |

## Local run (demo only, no agent)

```bash
cd website
python3 serve.py
# http://127.0.0.1:8765/check-url.html
```

Without `AMASTAN_AGENT_TOKEN`, Cloudflare and local demo policy still answer alone.

## Production: Cloudflare Pages + appliance agent

### 1) Deploy site (KV + Functions)

```bash
export CF_API_TOKEN='…'
export CF_ACCOUNT_ID='…'
export CF_ZONE_ID='…'
export AMASTAN_AGENT_TOKEN="$(openssl rand -hex 24)"
./scripts/cloudflare-setup.sh
# save AMASTAN_AGENT_TOKEN — same value on the appliance
```

Or set the secret later:

```bash
export AMASTAN_AGENT_TOKEN='…'
./scripts/set-agent-secret.sh
```

Bindings:

| Binding / secret | Purpose |
|------------------|---------|
| `CHECK_HISTORY` (KV) | Jobs, queue, history, last agent ping |
| `AMASTAN_AGENT_TOKEN` | Bearer token for `/api/agent/*` |

### 2) Run agent on the appliance

Sidecar must be healthy: `curl -sf http://127.0.0.1:8010/health`

```bash
cd /home/swg/swg-project/website   # or your synced path
cp env.example lab-agent.env       # edit secrets — do not commit
# AMASTAN_MAILBOX_URL=https://amastansolution.com
# AMASTAN_AGENT_TOKEN=…same as Pages…
# AMASTAN_CLASSIFY_URL=http://127.0.0.1:8010/classify
# AMASTAN_CLASSIFY_TOKEN=…from scripts/identity/generate_jwt.py…

set -a && source lab-agent.env && set +a
python3 lab-agent.py
# optional: systemd using lab-agent.service.example
```

### 3) Verify

```bash
curl -sS https://amastansolution.com/api/check-url/health
# expect: agent_configured=true, lab_online=true, kv_bound=true while agent runs

curl -sS -X POST https://amastansolution.com/api/check-url \
  -H 'content-type: application/json' \
  -d '{"url":"https://example.com"}'
# expect: queued_live=true, mode=pending, job_id=…
```

If the agent stops, Check URL returns `lab_offline` (503) when the token is configured — it will not silently fake a live verdict.

## Public API

| Method | Path | Who |
|--------|------|-----|
| `POST` | `/api/check-url` | Browser |
| `GET` | `/api/check-url/jobs/{id}` | Browser poll |
| `POST` | `/api/check-url/jobs/{id}/seen` | Browser displayed live result |
| `GET` | `/api/check-url/health` | `{ lab_online, agent_configured, kv_bound }` |
| `GET` | `/api/agent/inbox` | Appliance agent |
| `POST` | `/api/agent/ack` | Appliance agent |
| `POST` | `/api/agent/result` | Appliance agent |
| `POST` | `/api/agent/ping` | Appliance agent (optional) |

Never expose sidecar `:8010` or Keycloak to the internet. Never put classify JWT or agent token in browser JS.

# AI-SWG Host Agent

Privileged root daemon that applies network intent to netplan on the appliance host.

**ADR:** [docsV2/ADR_NETWORK_PROVISIONING.md](../docsV2/ADR_NETWORK_PROVISIONING.md)

## Install (appliance)

```bash
sudo ./scripts/runtime/install-host-agent.sh
sudo systemctl status swg-host-agent
```

## API (UDS ` /run/ai-swg/host-agent.sock`)

| Method | Path |
|--------|------|
| GET | `/v1/network/status` |
| GET | `/v1/interfaces` |
| GET | `/v1/interface` |
| POST | `/v1/network/desired` |
| POST | `/v1/network/apply` |
| POST | `/v1/network/confirm` |
| POST | `/v1/network/rollback` |

Sidecar proxies these at `/admin/network/*` when `SWG_APPLIANCE_MODE=1`.

## Authentication

When `SWG_HOST_AGENT_TOKEN` is set (non-empty), every UDS request must include header
`X-SWG-Host-Agent-Token` with the same value. The sidecar reads the same env var and
sends the header automatically. Leave unset for local dev without a shared secret.

On appliance hosts, set the token in `/etc/swg/host-agent.env` (loaded by systemd) and
in the sidecar `.env` / compose environment.

## Dev (non-root, status only)

```bash
cd host-agent
pip install -r requirements.txt
PYTHONPATH=. python -c "from swg_host_agent.netplan_render import render_netplan; print('ok')"
```

# Hop client (`bridge/goblin_hop.py`)

Amastan sidecar code copies this module to talk to Goblin when `RBI_ENGINE=goblin`.

## Quick start

```python
from goblin_hop import GoblinHop

hop = GoblinHop.from_env(forbidden_hosts=frozenset({"0.0.0.0", "::", "192.168.122.78", "192.168.122.79"}))
if hop is None:
  ...  # engine not goblin or env incomplete

if await hop.available():
    session = await hop.open_for_user(user_key="alice", url="https://example.com/", image_id="firefox")
    # Open session.connect_url in the user browser (ticket is in the URL; never log it).
```

Environment variables:

| Variable | Role |
|----------|------|
| `RBI_ENGINE` | Must be `goblin` for `from_env()` |
| `GOBLIN_HOP_URL` | Goblin API base (`https://host:8088` — no path, query, or userinfo) |
| `GOBLIN_HOP_TOKEN` | Hop bearer token |
| `GOBLIN_HOP_CA_FILE` | Optional PEM file for TLS verification (farm CA) |
| `GOBLIN_HOP_ALLOW_HTTP` | `1`/`true` to allow plaintext HTTP (lab only; one warning is logged) |
| `GOBLIN_HOP_ALLOW_LOCAL` | **Appliance mode only:** `1`/`true` allows loopback and the lab `.78`/`.79` hop URL targets; unspecified (`0.0.0.0`, `::`) and link-local stay refused. One warning at client construction. |

TLS verification is always enabled; there is no insecure mode.

Default (no `GOBLIN_HOP_ALLOW_LOCAL`): refuse unspecified, loopback, link-local, and the appliance lab addresses (`.78`/`.79`). Use `GOBLIN_HOP_ALLOW_LOCAL` only when Goblin hop runs on the same SWG appliance and the gateway URL is loopback or the appliance's own address.

## API surface

| Method | Goblin endpoint | Returns |
|--------|-----------------|---------|
| `available()` | `GET /v1/images` | `bool` |
| `overview()` | `GET /v1/overview` | `Overview` |
| `list_images()` | `GET /v1/images` | `ImagesResult` (pack ids only: firefox, brave, chrome) |
| `create(...)` | `POST /v1/sessions` | `Session` |
| `ticket(session_id)` | `POST /v1/sessions/{id}/ticket` | `TicketResult` with fresh `connect_url` |
| `destroy(session_id)` | `DELETE /v1/sessions/{id}` | `bool` |
| `list_sessions()` | `GET /v1/sessions` | `tuple[Session, ...]` |
| `open_for_user(...)` | list + ticket or create | `Session` |

`create` refuses `tor-browser` with `ValueError` before any network call.

`connect_url` may contain a one-time ticket query parameter `t`. Use `redact(url)` in logs.

## Per-user reuse

`open_for_user(user_key, url, image_id, ...)`:

1. Normalises `user_key` the same way Goblin stores hop `created_by` (`amastan:<name>` prefixing).
2. Lists running sessions; if one matches the same `created_by` and the same target URL **host** as `url`, issues a new ticket and returns that session.
3. Otherwise calls `create`.

**Race:** two simultaneous opens can both miss the reuse path and create two sessions. The sidecar's own tracked-session table remains the authority for UI state.

**Not guaranteed:** sticky affinity across Goblin restarts, reuse when `target_url` host differs (subdomains, ports), or when the front proxy is disabled (ticket endpoint may 503).

## Error mapping

Client methods raise typed exceptions (never silent `None` on the class API):

| HTTP | Goblin `detail` | Exception | `reason` |
|------|-----------------|-----------|----------|
| 401 | `token required` | `Unauthorized` | `unauthorized` |
| 403 | `operator token required` | `Unauthorized` | `unauthorized` |
| 422 | `image is not pinned` | `NotPinned` | `not_pinned` |
| 422 | other catalog/validation string | `Unavailable` | `unavailable` |
| 429 | capacity body (`reason`: `max_sessions` / `ram` / `cpu` / `ports`) | `CapacityFull` | same as Goblin `reason` |
| 409 | `image not pulled` | `ImageNotPulled` | `image_not_pulled` |
| 503 | `session firewall not installed` | `FirewallMissing` | `firewall_missing` |
| 503 | `session network needs migration` | `NetworkNeedsMigration` | `network_needs_migration` |
| 503 | `failed to configure front proxy route` | `ProxyRouteFailed` | `proxy_route_failed` |
| 503 | other (e.g. `failed to start sandbox`, `proxy not enabled`) | `Unavailable` | `unavailable` |
| 5xx | other | `Unavailable` | `unavailable` |
| transport | — | `Unavailable` | `unavailable` |

Unknown HTTP statuses also raise `Unavailable` with `status_code` set.

Deprecated module-level `create_session` / `list_images` / … still return legacy shapes (`None` or Kasm-like dicts) for older sidecar code.

## What this module does not do

- Pull images, read audit, or call operator-only routes.
- Launch Tor via hop.
- Disable TLS or bind Goblin on unsafe addresses (forbidden hosts are injected by the appliance).
- Replace sidecar session bookkeeping.
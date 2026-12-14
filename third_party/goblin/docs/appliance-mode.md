# Appliance mode (H6)

Goblin runs as a **compose fragment** on the SWG appliance guest (`deploy/appliance/goblin.compose.yml`, included by `swg-project` in slice A2). The farm VM (`goblin-01`) is unchanged when `GOBLIN_APPLIANCE` is unset.

## Layout

| Service | Role |
|---|---|
| `goblin-control` | FastAPI control, SQLite, tickets, proxy routes. **No** `docker.sock`. |
| `goblin-runner` | Only Goblin container with Docker socket; **`network_mode: none`**. Unix API on volume `goblin-runner-sock` (mode 660, GID `GOBLIN_RUNNER_GID` / 10010). |
| `goblin-proxy` | Caddy on **`SWG_DATA_IP`:`4443`** as uid **10003** with `group_add` **10001** (TLS + control-sock volume); `cap_drop: ALL`, **`cap_add: NET_BIND_SERVICE`** (exec pinned Caddy binary — see [security.md](security.md)), `no-new-privileges`. |
| `goblin-turn` | coturn on data IP; **`cap_add: NET_BIND_SERVICE`** with `cap_drop: ALL` (file cap on `turnserver` — see [security.md](security.md)); **`goblin-turn-render`** writes `turnserver.conf` to **`goblin-turn-config`**; coturn runs `turnserver -c /etc/coturn/turnserver.conf` only. |

Networks (fixed `name:` + `com.docker.network.bridge.name` from env): `goblin-sessions` (optional `ip_range` for dynamic addresses; proxy/control fixed IPs must sit outside it), `goblin-hop` (internal). Control binds hop HTTPS on `GOBLIN_HOP_CONTROL_IP` only; sessions reach control's `GOBLIN_CONTROL_SESSIONS_IP` only via firewall DROP. **goblin-proxy** joins both bridges (`GOBLIN_PROXY_IP` on sessions, `GOBLIN_HOP_PROXY_IP` on hop); control's route probe uses the hop address so sessions-subnet firewall rules need not allow control → proxy.

**Host vs container env:** `GOBLIN_TLS_CERT_HOST` / `GOBLIN_TLS_KEY_HOST` / `GOBLIN_TURN_SECRET_FILE_HOST` / `GOBLIN_FIREWALL_HOST_DIR_HOST` are host bind sources for compose `volumes:` only. `GOBLIN_TLS_CERT` / `GOBLIN_TLS_KEY` / `GOBLIN_TURN_SECRET_FILE` in the mounted appliance env are **in-container** paths (`/run/secrets/...`, `/run/goblin-fw`). Parent dirs **`0711`**. Set `GOBLIN_DOCKER_GID` to the host GID of `/var/run/docker.sock` for the runner's `group_add`.

| Host bind file | mode | owner (host) | readers |
|---|---|---|---|
| TLS cert | `0644` | `10001:10001` | control, proxy (`group_add` 10001) |
| TLS key | `0640` | `10001:10001` | control (owner), proxy (`group_add` 10001) |
| TURN secret | `0440` | `0:10001` (root:goblin) | **goblin-turn-render** (uid 10001), **goblin-turn** (uid 65534 + `group_add` 10001) |

Prep uses the same **`chmod` then `chown`** helpers as the sim (`scripts/appliance-sim-secrets.sh`).

`GOBLIN_ENV_FILE` (host path) is passed to compose via `env_file:` for control/runner/turn (variables only — no duplicate bind mount into control). Host firewall install/hash/`--print` use the same file via `load_settings()` — no parallel rule inputs in shell. Before `compose up`, the lab sim runs bind-mount preflight (`python -m control.appliance_bind_preflight`) and file-capability preflight (`python -m control.appliance_filecap_preflight`) on `docker compose config` output.

Volumes: `goblin-runner-sock` (runner + control), `goblin-control-sock` (control + proxy for H3 `forward_auth`), `goblin-proxy-routes` (control + proxy; one-shot **`goblin-volume-init`** reuses the **`goblin-control`** image as root to `chown` **`10001:10001`** on fresh named volumes including **`goblin-turn-config`** before turn-render/proxy/control start), `goblin-fw` host dir → control read-only for `firewall.status`.

UID/GID: control **10001**, proxy **10003** (`group_add` **10001** for host TLS key `0640` and `goblin-control-sock`), runner **10002**, runner socket group **10010** (`group_add` on control). Runner accepts RPC only from control UID via `SO_PEERCRED`. Appliance compose services use **`cap_drop: [ALL]`** and **`security_opt: [no-new-privileges:true]`** (including runner — Docker socket is via `group_add`, not capabilities). Bind preflight treats uid **0** with default capabilities as **`CAP_DAC_OVERRIDE`**; hardened services are checked by mode bits only.

## Trust boundaries

- Control validates specs with `spec_is_safe()`; **runner re-validates** and enforces catalog digests.
- Runner verbs: `start_session`, `stop_session`, `inspect_session`, `list_sessions`, `pull_image`, `proxy_exec` (Caddy fmt/validate/reload on `goblin-proxy` only), `proxy_status`, `health`.
- Host iptables (`GOBLIN_HOME=/opt/goblin` + `goblin-appliance-firewall.sh`) require **`GOBLIN_FIREWALL_HOST_DIR`** (systemd `Environment=` or caller export; no silent default). Install writes `firewall.status`; **`--verify`** only refreshes that file. Inside control, use **`--print-expected`** and **`--status-hash`** only (no `NET_ADMIN`). `goblin-session-firewall.timer` runs **`goblin-session-firewall-verify.service`**. Missing/stale/wrong hash → create **503**.

## Capacity

- Product ceiling **10** (`GOBLIN_APPLIANCE=1`); `GOBLIN_MAX_SESSIONS` > 10 is clamped with a warning.
- `GOBLIN_GATEWAY_RESERVE_MIB` (default 12288) is counted **before** `GOBLIN_RAM_RESERVE_MIB` in admission. Optional `GOBLIN_LICENCE_MAX_SESSIONS` is another `min()` term (not verified in this repo).
- Seats follow the Firefox table in [decisions.md](decisions.md#2026-11-15--firefox-session-memory-limit-2560-mib-measured-on-goblin-01).
- `GET /v1/overview` reports `mode`, reserves, and `seats_left`.

## Session behaviour

- **Tor off** on appliance (env ignored).
- `POST /v1/sessions` accepts optional `owner`. **`GOBLIN_OWNER_KEY`** (≥32 chars, appliance-only) hashes owners; not logged or exposed on overview. Reuse under `create_lock`; statuses `pending`/`running` only (**200**, fresh `connect_url` ticket).
- Public bind: `SWG_DATA_IP` allowed (including lab `.79`); `SWG_MGMT_IP` / loopback / wildcards refused (`control/bind.py`). Farm mode still refuses `.78`/`.79`.

## Egress (honest)

Until gateway egress filtering (H5), sessions are **isolated, not filtered**: the session bridge firewall blocks RFC1918, appliance host IPs, and compose internal subnets (`GOBLIN_INTERNAL_BLOCK_SUBNETS`, `GOBLIN_APPLIANCE_HOST_IPS`), but general internet egress is allowed. H5 will route browsing through the SWG data proxy.

## API reachability

- No published `ports:` on control. Caddy talks to control on `GOBLIN_CONTROL_SOCKET`. Gateway hop client uses `goblin-hop` over HTTPS with Goblin CA; set **`GOBLIN_HOP_ALLOW_LOCAL=true`** for lab hop tests (see `bridge/` docs).

## Lab until cutover

`scripts/appliance-sim.sh` on `goblin-01` uses dedicated session port bases (default HTTP **9100**, UDP **53000**) so it does not collide with the farm's **9000** / **52000** publishes on `SWG_DATA_IP`. (`SWG_DATA_IP=192.168.122.80`, `GOBLIN_PUBLIC_PORT=4443`) exercises the stack **beside** the farm. Farm `scripts/verify-live.sh` must still pass after teardown.

**A2 / containerd snapshotter:** build `goblin-control` and `goblin-runner` **sequentially** (`compose build goblin-control` then `compose build goblin-runner`), not in one parallel `compose build` — Docker 29 with `io.containerd.snapshotter.v1` can race on shared base layers.
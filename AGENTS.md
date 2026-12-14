# AI-SWG agent notes

## Canonical environment
- Runtime: lab appliance, repo `/home/swg/swg-project`
- **Two planes (roles, not hardcoded IPs).** Resolve `SWG_MGMT_IP` / `SWG_DATA_IP` (or host-agent desired). Never collapse them. Never bind LAN roles on `0.0.0.0`. Community single-plane `:8000` is not the live HA path.
  - **Management:** SSH, Admin UI `http :8080` (default) or `https :8443` when `ADMIN_UI_SCHEME=https` (`:8080` → 308 redirect), Grafana via `/grafana/` on Admin UI origin, Keycloak via same origin in HTTPS mode (break-glass `ssh -L 8090:127.0.0.1:8090`), Prometheus `:9090`, Alertmanager `:9093`
  - **Data:** HAProxy `:80/:443`, Goblin `:4443`, sidecar HTTP `:8010` for Windows `/pilot/*` (enroll, heartbeat, DLP), Wave B TLS extra `:8443` (HTTP `:8010` stays)
  - **Loopback only:** Envoy admin, Redis, Mongo, Triton, cert-rotator
- Lab examples (re-measure if DHCP moves): mgmt `192.168.122.78`, data `192.168.122.79`. SSH `swg@$SWG_MGMT_IP` (data `:22` closed).
- Sidecar on-box: `http://127.0.0.1:8010`; Windows **enroll** stays data HTTP `:8010`. Live enrolled WIN11 control plane is **HTTPS `:8443`**. PAC is not live.
- Windows enroll is **data** `:8010`, not Admin UI, not management, not Community `:8000`. Empty Firefox to Admin UI via the proxy is Envoy `:80`, not a wrong URL.

## Windows agent — frozen baseline (2026-10-25)

Do not reopen these. Isolation work starts from this deployed WIN11-01 state.

* The PAC fallback and `labDirectProxy` constant are permanently removed.
* The agent strictly enforces `proxy_mode=direct` for `192.168.122.79:80`.
* The tray UI relies exclusively on the named pipe IPC payload for network intent and no longer scrapes the registry.
* Control-plane URL migrations use a 5-second authenticated probe on `GET /pilot/status` and an atomic rename of `state.json`.
* The "first-tick revert" is active: if an ack/heartbeat fails immediately after a URL swap, the agent rolls back the configuration.
* The legacy `:8010` HTTP listener remains open for enrollment, while `:8443` serves as the live TLS control plane hop.
* Token persistence is safe across CA updates (`device_token_enc` survives `SaveCACertPath`).
* Isolated stays gated on two distinct NICs.
* Endpoint registry Live is the operator list. Re-enroll of the same hostname replaces the previous live row; Archive delete does not PurgeState.

Blueprint: `docs/audits/windows-agent-architecture-current.md`.
- Plane isolation (`isolated` | `linked`) is an operator switch on Network / `swg-admin`; Isolated needs **two NICs**. Lab stays `linked` until a superadmin applies Isolated.
- Routing / bind / enroll / Admin UI changes: read `appliance-canonical-ip` first.

## After code changes
1. `./scripts/appliance/deploy-lab-appliance-ha.sh`
2. `./scripts/appliance/run-lab-qa-manifest.sh`

## Safety
- Do not break the running HA stack; check `docker ps` before heavy tests
- Never run the full sidecar test suite against a live full HA stack
- Ignore `*.qcow2`, logs, `node_modules/`, `target/`, venvs (see `.cursorignore`)
- Commit only when asked; prefer commit on appliance after tests pass

## DLP architecture (locked 2026-10-27)

- **Option 3 facade:** Wasm → sidecar only for classify/tap. No dual-send. No Wasm→DLP path-split.
- HA body tap remains A-002 detect-and-alert (`scan_path=tap_stream`, `risk_action=alert`). Phase A = external `dlp-worker`; Phase B engine must not steal `/classify/fast` until measured.
- Compliance UI defaults to `view=violations`; Detect-only badge for `tap_stream`; justify `path` optional; case drawer evidence `not_configured` until MinIO.
- Phase B `dlp-engine` internal API exists; `DLP_ENGINE_CLASSIFY=0` hold (no `/classify/fast` steal).
- Wave 3: multipart/image explicit skip metrics; A-002 mid-upload kill still held; USB kernel not claimed.
- Enterprise spine E1–E6 (2026-10-27): E1 Goblin+skip shipped; E2 `dlp_cases` + MinIO retention days; E3 honesty/`DLP_ENDPOINT_KERNEL_USB=0`; E4 `DLP_BODY_PREVENT_EXT_PROC=0` named-buyer; E5 engine deep-extract scaffold; E6 SIEM `dlp_case` mapper (native adapters deferred). See `enterprise-dlp-spine.md`.
- W7/W8 (2026-10-27): Goblin `GOBLIN_OVERFLOW_ACTION=busy_page` + gen-AI host list + session reuse; USB `dlp.inline.*` log-only IPC (claim still gated). Verify: `verify-dlp-w7-soc.sh`, `verify-dlp-w8-latency.sh`.
- Canonical: `docs/audits/dlp-future-container-2026-10-27/01-architecture.md`
- Skill: `dlp-facade-phase-a`
- **AI traffic exception (2026-11-26, founder):** requests the Wasm filter tags as a catalogue AI app go Envoy ext_proc → `ai-guard` and may be held and blocked. Classify and tap stay Wasm → sidecar. Record: `docs/decisions/2026-11-27-ai-traffic-inline-check.md`.

## Skills
- DLP facade / Phase A worker split → `dlp-facade-phase-a`
- Deploy/QA/tunnels → `lab-appliance`
- Security/audit findings → `swg-security-review`
- Sidecar API work → `sidecar-api`
- Week-1 honesty (IP, health, Redis, git/SKU, cert CLI) → `week1-honesty-lead`
- Mgmt vs data IPs / Wasm bypass / goblin relay → `appliance-canonical-ip`
- Dashboard vs Envoy `/ready` → `dataplane-health-oracle`
- Leftover `redis-1` → `redis-sentinel-hygiene`
- `amastanctl` onto appliance → `appliance-git-sync`
- Leaf/warn split + `swg-admin` certs → `cert-bar-cli`
- Live allow/block/RBI + Triton probe → `dataplane-verdict-probe`
- Good vs false verdicts on that evidence → `dataplane-verdict-judge`
- ~2000 Tranco good-URL bed → same probe/judge skills (`12-`/`13-` reports)
- Mgmt vs data LAN reachability + Windows DLP path → `dual-home-reachability`
- Rest of October (Windows enroll, CLI MVP-2, notifications, naming) → `october-rest-lead`
- Windows live enroll / PAC vs `:8010` → `windows-enroll-e2e`
- `swg-admin` license/ldap/rbi/audit → `cli-mvp2`
- Enterprise notify catalog/routing/channels → `notifications-enterprise`
- Policy-backup label / stub UI / email stub → `honest-naming-stubs`
- Oct 15 function residuals (CLI/product leftover IDs) → `oct15-function-lead`
- `swg-admin` ssh/endpoints/dlp/computers → `cli-ssh-endpoints-dlp`
- system-health cert-rotator/goblin/host-agent → `dashboard-health-extras`
- Policy backup download button → `backup-download-ui`
- Compliance DLP policy tab → `dlp-policy-ui`
- Prom warn 21 / CA stage timeout → `cert-clock-alignment`
- Grafana/goblin Health, lab-origin, rotator BrokenPipe → `compose-hygiene-residuals`
- Windows honesty weeks 2–4 (direct proxy, retry, pipe, justify, dns) → `windows-agent-honesty-w234-lead`
- PAC vs lab direct `.79:80` → `windows-agent-direct-proxy`
- Software download retry / resume job → `windows-agent-software-progress`
- Named pipe IU DACL + PID log → `windows-agent-pipe-acl`
- Tray loopback justify dialog → `windows-agent-justify-ui`
- `dns_ok` vs leftover NRPT intent → `windows-agent-dns-honesty`
- Wave B (JWT 30d, TLS :8443, lab Authenticode, Quay diagnose) → `next-wave-wave-b-lead`
- Device JWT 30d + generation/grace → `jwt-device-ttl-generation`
- Sidecar HTTPS second listener `.79:8443` → `sidecar-tls-second-listener`
- Lab Authenticode Pilot-CA leaf → `windows-agent-authenticode-lab`
- Hunt Pilot CA key via cert-rotator RW / `.ca-rotate` → `wave-b-authenticode-debug`
- Quay Minio 401 diagnose / leftover `:3001` → `quay-minio-diagnose`
- WIN11 tshoot tiles (Administrateur not enrolled / proxy EOF) → `windows-agent-troubleshoot`

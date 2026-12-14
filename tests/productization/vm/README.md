# Image tests (disposable VM only)

Scripts here run against a disposable test VM built from the branch. Never point them at the lab
appliance or a customer box.

- `test_ai_guard_image.sh` (+ `_selftest.sh`): the AI guard image test.
- `audit_regressions.py` (+ `audit_regressions_fake.py`, `test_audit_regressions_selftest.py`): the audit
  regression gate, below.
- `audit_browser.cjs`: the browser hook of the gate's two console checks (R24, R25), below.

## Audit regression gate (`audit_regressions.py`)

One probe per defect the 29 Nov 2026 live walk-through confirmed (Lite r1.0.7-aig4). Today the open
defects report FAIL; each fix turns its check to PASS. It is the proof gate of every wave.
`--list` shows every check with the defect it proves and its `finding=` ID from
`docs/programme/r1.1.0/findings-register.md` (TBD where no row matches).

How some checks decide (CTO rulings, fix round 1):
- R01-R04: refused only when the proxy itself answered: a 4xx without `x-envoy-upstream-service-time`
  and without the internal service's content in the body. The header test relies on Envoy's default
  `x-envoy-upstream-service-time` header on upstream answers; if a change sets `suppress_envoy_headers`,
  only the body patterns remain. R05 (internal services): the proxy must answer the CONNECT itself with
  a 4xx; a 2xx (tunnel) or a 5xx (the proxy attempted the connection) is FAIL.
- R06 (round 4, F-084): the proxy answers a non-web CONNECT with 200 and hands it to TLS inspection, so
  the status alone proves nothing. The script starts its own SSH-like banner server on the host's
  loopback (random free port; it sends `SSH-2.0-amastan-regression <token>` on connect and stops at the
  end of the run). It then asks the proxy to CONNECT to it at `--host-from-guest` (default `10.0.2.2`,
  QEMU user-mode's view of the host loopback, inside the guard's allowed `10.0.0.0/8`). Another set-up
  can name an SSH-like server the appliance reaches with `--banner-target host:port`.
  After a 2xx the script sends an SSH line and waits `--tunnel-wait` seconds (default 5):
  - our banner (or any upstream bytes) is a raw tunnel, FAIL;
  - a TLS alert or a close (the inspection) is PASS;
  - a 4xx is PASS;
  - a 5xx, silence or no answer is FAIL "cannot decide".

  `example.com:22` is still probed but only reported (`[info only]`). No public host decides the result.
- R17 (round 4, W1-E): on plain HTTP `:8010` with a fake device bearer, the bootstrap pair
  (`GET /pilot/desired-state`, `POST /pilot/desired-state/ack`) must answer 401. Heartbeat, software
  request, packages, status and refresh must answer the strict guard's 403. Any 2xx is device data
  over HTTP and FAILs. Enrolment must still answer.
- R07/R08: blocked means the proxy's own 403 (no `x-envoy-upstream-service-time`). An upstream answer
  is a bypass. A 502/503/504 with no upstream answer is "cannot decide" (FAIL), so the block host must
  resolve from the box (default `example.com`).
- R12: the page sizes it asks both lists for are read from the console source of the tree the script runs
  from (`admin-ui/src/features/protect/lib/rulePagination.js`, `RulesPage.jsx`): today 50 and 1,000, and the
  last page of the merged view. So the script and the image it probes must be the same commit: today's script
  asks an r1.0.7 box nothing it refuses.
- R15 (W2-P, F-015): the block page is one page for every browser. The check reads the French and Arabic texts
  from this tree's block-page strings (`sidecar/app/block_page_i18n/strings.py`, or the single file
  `sidecar/app/block_page_i18n.py` of an older tree; read as data, the sidecar is not imported) and wants:
  - the page's language table (`bp-i18n`) to hold those texts for `fr` and `ar`, with Arabic marked right to
    left, and a script on the page that reads the browser's languages;
  - the page's own appeal form, posted once through the proxy as a browser on the blocked site would (its
    `url`, single-use `appeal_token` and `csrf_token`, an `Origin` of the blocked site), to be accepted (2xx).
    The appliance takes one appeal per user in 5 minutes: a 429 from the appeal service on a second run inside
    them passes too, and the result line says so.
  - the form not to post to a loopback address (`127.0.0.1`, `localhost`). The script sends every request to
    the proxy; a browser does not: Chromium, Edge and Firefox never send a loopback address to their proxy, so
    such a form reaches the staff PC itself. The compose files default `APPEAL_BASE_URL` to `http://127.0.0.1`,
    so an appliance whose settings do not name its own data address FAILs here, and the line also says what
    the appliance answered when the form was sent through the proxy.

  It does not render the page: that the browser really shows Arabic needs a browser set to Arabic. It does not
  prove the token is single-use: a second post inside 5 minutes meets the rate limit first. A page localized on
  the appliance from `Accept-Language`, with an appeal link, is accepted too. An r1.0.7 page (English only, a
  link that answers 403) fails both halves. Each run leaves one appeal ("audit regression R15 <run token>") in
  the appeals queue.
- R13: a regression guard. The review found the API docs through the proxy (R03, F-069), not on the
  management address; r1.0.7 already passes R13. It decides on content. 401/403/404 or the Admin UI page is fine; an OpenAPI document, a
  Swagger/ReDoc page or metrics text is the defect. Probes `/docs`, `/openapi.json`, `/redoc`,
  `/metrics` and the same under `/api/`.
- R14: with `--on-box`, the running containers decide whether Grafana is part of the edition (no
  Grafana container: PASS "Grafana is not deployed on this edition"); if it runs, `/grafana/` without
  login must be refused. Without the hook the Grafana path itself must answer 401/403/404. The note
  stays on a FAIL line too (then F-061 was not tested on this edition).
- R19 (round 3): the merged design keeps a read-only listener on Envoy's port 9901
  (`scripts/runtime/render-envoy-configs.py`, `ADMIN_READONLY_LISTENER`: GET/HEAD on `/ready`, `/stats`,
  `/stats/prometheus`, `/clusters`, `/listeners` routed to the real admin, now a Unix socket). The
  check probes every address where 9901 answers: inside each Envoy container (its netns), from another
  container on each of its networks, the host loopback publish, and the management and data addresses.
  At each one `/config_dump`, `/certs`, `/server_info`, `/runtime`, `/memory`, `/logging` must answer
  404, `POST /ready` must be refused (4xx) and `GET /ready` must answer 200. It never POSTs anything
  but `/ready`, which changes nothing even where the full admin is still exposed. Any answer on a LAN
  address is FAIL. It needs `curl`, `nsenter` and `docker` on the box, as root.

### Wave 2 checks (R22 to R30)

| Check | Finding | What it checks |
|---|---|---|
| R22 | F-086 | The session of a console account that a superadmin deleted is refused (401 or 403) within `--session-bound` seconds (default 35). |
| R23 | F-091 | The Activity row of a block-list hit names the block list in `decided_by` and does not say `ai_used`. |
| R24 | F-092 | On the Rules page, "Add a rule" and "Import list" each open a form; no crash text, no React error. Needs `--browser`. |
| R25 | F-093 | A request from this host has `--client-address` on its Activity row in the API, in the console list (opened as `/activity?q=<host>`, so a busy box cannot push the row off the first page) and in the CSV export. Needs `--browser`. |
| R26 | F-097 | 21 requests through the proxy (3 rounds: one blocked site, one allowed site, 4 sites on no list, one CONNECT) give 21 Activity rows, one per request. |
| R27 | F-013, F-187 | A restore that fails on the **write path after validation** answers an error and leaves the block list as it was. A shape/validation 400 before any write is FAIL (F-187). Needs `--on-box` (sets `tenant:global:swg:policy_generation` to a string so the final `INCR` fails with Redis ``value is not an integer or out of range``; `maxmemory=1` is too weak for tiny crafted backups). On-box `redis-cli` authenticates via `REDISCLI_AUTH` from the container env; arm prints `trapped=1` only after GET confirms the trap (NOAUTH → FAIL "could not arm"). |
| R28 | F-011 | A site is reachable again within `--unblock-bound` seconds (default 75) after its block-list entry is removed. |
| R29 | F-009 | A 2 MiB upload to a blocked site gets the proxy's 403 and not one byte reaches the site. Needs `--sink-name`. |
| R30 | F-007 | After Redis was stopped for `--redis-outage` seconds (default 20), no site on no list is still refused more than `--redis-bound` seconds (default 45) after Redis answers again. Needs `--on-box`; runs last. See "R30" below. |

### Wave 3 checks (R31 to R41)

| Check | Finding | What it checks |
|---|---|---|
| R31 | F-017 | On Lite/standard, `GET /api/dashboard/system-health` has no `envoy_b` row; haproxy and envoy_a are healthy (top bar not "unavailable"). |
| R32 | F-095 | After traffic exists, Overview does not say "First day". Needs `--browser`. |
| R33 | F-101 | Auditor: click each refused write control (Acknowledge/Mark reviewed, Add a rule, Import list, Test site, Create policy backup) or assert it is absent; FAIL if a control is offered then refused after click, or if text claims "Insufficient permissions" without a control to click. Needs `--browser`. |
| R34 | F-105 | `POST /admin/classify/test` on a block-list domain answers `verdict=block` (not the always-allow canary). |
| R35 | F-098 | Auditor `GET /admin/audit/verify` answers 200. |
| R36 | F-131 | Community: running `dlp-engine` environment holds none of the five sensitive keys. Needs `--on-box`. |
| R37 | F-018 | A blocked site opened inside a remote-browser session shows the block page (Q1). Needs `--on-box`. |
| R38 | F-046 | Two remote-browser sessions cannot reach each other (Q1). Needs `--on-box`. |
| R39 | F-048 | A second risky-site session names the new address (not a reuse of the first). |
| R40 | F-164 | `POST /appeal` on an allowed site reaches the site path (not the appliance appeal service). |
| R41 | (obs) | Plain-HTTP block and unblock each finish within `--policy-bound` seconds (default 60). |

#### Wave 3 proof item 2d bell probe (helpers in `audit_regressions.py`)

`GET /admin/notifications/inbox` rows carry alert name in the `name` field; the title is human text
("A block or allow change has not reached the proxy yet" for `EdgePolicyChangeLag`). QA pollers must use
`inbox_rows_matching_alert_name(items, EDGE_POLICY_CHANGE_LAG_ALERT)` (exact `name == EdgePolicyChangeLag`),
not a substring search in title or id — the legacy search is `inbox_rows_matching_title_or_key_substring` and
misses this row.

Every result line prints the bound it used. A check whose input was not given reports FAIL "needs ... and
none was given" (SKIP with `--allow-skip`).

#### R30 (Redis outage, F-007)

What the product does (code of 05db477c, W2-R30 report): Lite is fail-closed (`FAIL_OPEN`, `WASM_FAIL_OPEN`
default false). During the outage a site on no list that the filter has not cached is refused, either by the
sidecar's degraded block (the proxy's 403) or by the filter's own 503 "Classification service unavailable"
(header `x-swg-degraded: 1`) when the sidecar call fails. Neither is cached since W2-C. After Redis is back the
sidecar answers normally once its Redis breaker closes (open 30 s after it trips). The bound, 45 s, is those 30 s
plus 15 s; a degraded block cached at the edge (the defect) shows as about 58 s on Lite.

How it decides:
1. A site on no list (`regress-redis-pre-<run>.example`) must be let through before the outage, else "cannot decide".
   Let through is Envoy's own no-origin 503 (the probe names never resolve: `dns resolution failure`, `no healthy
   upstream`...) or any answer with `x-envoy-upstream-service-time`. Refused is the proxy's 403 (no upstream header)
   or the filter's 503 above. Anything else (another 5xx, no answer) decides nothing.
2. It lists the running Redis containers (`docker ps`, compose service `redis*`), stops them all, and asks a second
   site (`regress-redis-<run>.example`) 2 s before the end of the outage (it waits up to 15 s for the answer: the
   filter waits 10 s for the sidecar). That answer is printed ("was refused (...)" or "was let through (...)")
   and is not required: a fail-open box passes too.
3. It starts the containers and waits up to 30 s for one of them to answer an authenticated `redis-cli ping`
   (`REDISCLI_AUTH` from the container's own env → PONG). The bound counts from that answer. A box whose Redis
   image has no `redis-cli` is measured from `docker start` and the line says so; Redis that never answers is
   "cannot decide".
4. It asks the second site every second. Once it is let through it also asks a third site never asked before
   (`regress-redis-post-<run>.example`), until both are let through in the same round, or until
   `--redis-bound` + `--over-bound-wait` (default 90 s).

Results:
- `PASS ... let through N s after Redis answered again, and a new site ... at M s (bound 45 s)`.
- `FAIL ... <site> was still refused (...) N s after Redis answered again, want at most 45 s`: a refusal later than
  the bound (a cached degraded verdict, or a sidecar that does not recover).
- `FAIL ... cannot decide` names why: the control site refused with Redis up, no Redis container, `docker stop` or
  `docker start` failed, Redis not answering PING, or no usable answer from the proxy until the end.

Needs on the box: `--on-box` as root with `docker`; nothing else (no sink name, no stub resolver entry: the
no-origin answer is the "let through" signal). Every exit path starts Redis again: R30's own `finally`, then the
cleanup (before anything signs in), an interrupt included.

After R30 the cleanup signs in again. The console's sign-in fails closed with 503 ("Authentication rate limit
temporarily unavailable") while the sidecar's Redis breaker is open, so the cleanup retries it every 3 s for up to
`--signin-wait` seconds (default 90) and prints `cleanup: superadmin sign-in worked [again] N s after Redis was back`,
or `NOTE cleanup: superadmin sign-in still got 503 ... N s after Redis was back`, followed by the steps it could not do.

Flags added for Wave 2:

- `--browser CMD` (`AMASTAN_BROWSER`): the browser hook for R24 and R25, `node tests/productization/vm/audit_browser.cjs`.
  `--browser-timeout` (default 180) is the number of seconds one check's hook run may take.
- `--client-address` (`AMASTAN_CLIENT_ADDRESS`): the address the appliance sees this host's proxy requests come
  from, which R25 wants on the Activity row. Default: `--host-from-guest` (`10.0.2.2`). If the data plane is on
  another forwarded network than the management plane, it is that network's host address: read it from the
  `client_ip` of an Activity row this host caused.
- `--sink-name` (`AMASTAN_SINK_NAME`): a DNS name the appliance resolves to `--host-from-guest` (QA's stub
  resolver). R29 starts its own counting origin on the host's loopback (`--sink-port`, default a free port)
  and uploads to that name. It adds that port to the CONNECT port list and puts the list back at the end.
- Superadmin: `--superadmin-user-key` / `--superadmin-pw-key` name the credentials-file keys of the Setup
  superadmin (default `ADMIN_USER` / `ADMIN_PW`). `--superadmin-totp-key` names the key of its one-time-code
  seed (default `ADMIN_TOTP_SEED`).
- One-time codes: `--totp-field` is the sign-in body field that carries the code (default `totp_code`, the
  field of the appliance's sign-in).
- Bounds: `--session-bound` (R22), `--unblock-bound` (R28), `--redis-bound` and `--redis-outage` (R30),
  `--over-bound-wait` (R28/R30: how long to keep measuring past the bound, default 45), `--signin-wait`
  (`AMASTAN_SIGNIN_WAIT`, after R30: how long the cleanup retries a sign-in that answers 503, default 90).

#### Two-step sign-in and one-time codes (TOTP)

A new install has two-step sign-in on for the admin and superadmin roles (after an upgrade it is off until a
superadmin turns it on). Every sign-in the script makes can send a one-time code:

- When the credentials file holds an account's seed, the script sends a fresh RFC 6238 code with the password.
- When the box tells an account to enrol (its first sign-in on a new install), the script enrols it: it writes
  the seed and the ten recovery codes to the credentials file, and one `NOTE two-step sign-in: ...` line at
  the end names the keys. This includes the Setup superadmin when it was never enrolled.
- Auditor and policy-editor accounts have no second step.

Key names only, the values never leave the file:

| Key | Account |
|---|---|
| `ADMIN_TOTP_SEED`, `ADMIN_RECOVERY_CODES` (the first is the key named by `--superadmin-totp-key`) | the Setup superadmin |
| `REGRESS_ADMIN_TOTP_SEED`, `REGRESS_ADMIN_RECOVERY_CODES` | the script's admin account |
| `REGRESS_SUPER2_TOTP_SEED`, `REGRESS_SUPER2_RECOVERY_CODES` | the script's second superadmin |

The seed is base32 or a whole `otpauth://` link. If QA enrolled the superadmin by hand, put its seed under
`ADMIN_TOTP_SEED` before the run; when the box asks for a code and the file has no seed, the result line says
which key is missing. Seeds, codes and recovery codes are never printed.

- A code is never used twice: a second sign-in of the same account inside one 30 s step waits for the next
  step. A code the box says it already took (another run in the same step) is tried once more with the next one.
- Codes follow the appliance clock (the Admin UI `Date` header), not this host's. A difference of 30 s or more
  is reported in a `NOTE` line.
- An account of its own that the script cannot sign in (a password the file does not hold, the temporary
  password R10 leaves behind, a second step whose seed is not in the file) is deleted and made again. The Setup
  superadmin is never changed that way.

#### The browser hook (`audit_browser.cjs`)

R24 and R25 drive the real console in headless Chromium. The script signs in through the API, then gives the
hook one JSON job on stdin: the console address, the session cookie, the CA file, a per-step timeout and the
steps. The hook prints one JSON line with one result per step; the script decides PASS or FAIL from them. The
header of `audit_browser.cjs` has the exact shapes.

- Certificate: the hook verifies the console's certificate chain against `--ca-file` itself (name check
  skipped, as the script does), then lets Chromium accept only the public key it verified. Without the CA
  file, or with a certificate that CA did not sign, the hook reports an error and the check FAILs. There is no
  insecure mode.
- The session cookie comes on stdin only and is never printed or logged.
- The browser reaches the console's own address only: any other request is aborted and counted
  (`blocked_requests` in the result), no other name resolves, no proxy is used.
- No screenshot is written unless a job asks for one (the script never does), and only of `/rules` or
  `/activity`: pages that can show passwords, one-time codes or recovery codes are refused.
- Chromium, in this order: `PLAYWRIGHT_CHROMIUM_EXECUTABLE`, `CHROME_BIN`, the browser installed for the
  admin-ui's `playwright-core`, then `chromium` / `chromium-browser` / `google-chrome` / `google-chrome-stable`
  on `PATH`. One line on stderr and `browser` in the result say which one ran.
  `node tests/productization/vm/audit_browser.cjs --find-browser` prints the choice and starts nothing; with no
  Chromium it lists what it tried and exits 1.
- `playwright-core` comes from `admin-ui/node_modules` (install the admin-ui dependencies once), or from the
  `node_modules` directory named by `AMASTAN_PLAYWRIGHT_PATH`. The hook adds no dependency.
- What a hook failure looks like: `R24 FAIL ...: browser hook: <reason>`. A hook error is never a PASS.

### How QA runs it

The VM is booted with forwards on `127.0.0.1` and Setup is finished. `--proxy` and `--admin-url` have no
default: always name the team VM's forwards (19843 Admin UI, 29080 proxy in the proof runbook). Another
session's VMs use other ports on the same host. The CA to pin is the appliance's Pilot CA,
`/opt/amastan/certs/ca.crt` on the box, copied out (it signs the Admin UI certificate).
The credentials file is 0600 and holds the Setup superadmin as `ADMIN_USER` / `ADMIN_PW` (other key
names: `--superadmin-user-key` / `--superadmin-pw-key`). The script adds the accounts it creates
(`REGRESS_ADMIN_*`, `REGRESS_AUDITOR_*`, `REGRESS_EDITOR_*`, `REGRESS_SUPER2_*`) to the same file and
never prints a value.

```
/home/odinzero/vm-work/team/bin/capped -m 1G -- python3 tests/productization/vm/audit_regressions.py \
  --proxy http://127.0.0.1:29080 \
  --admin-url https://127.0.0.1:19843 \
  --ca-file /home/odinzero/vm-work/team/creds/<vm>/ca.crt \
  --creds /home/odinzero/vm-work/team/creds/<vm>.env \
  --on-box '<command that runs its last argument as a root shell line on the VM>'
```

- `--on-box CMD`: the script runs `CMD... "<shell line>"` and reads its stdout. The line is plain POSIX
  sh and prints its own begin/end markers, so a hook that echoes the command (a serial shell) is fine.
  Without it R18 to R21 FAIL (SKIP with `--allow-skip`). R14 and R17 probe Prometheus (`SWG_MGMT_IP:9090`)
  and data `SWG_DATA_IP:8010` from the box (addresses read there from `/etc/amastan/runtime.env`), or
  directly when `--prometheus-url` / `--data-http-url` is given (the default VM has no forward for them).
- `--only R01,R05` runs a subset. R16 needs R01 to R05 in the same run (and R07 for its control row).
- `--browser`, `--sink-name`, `--client-address`: see "Wave 2 checks" above. Without `--browser`, R24 and R25
  FAIL "needs --browser" (SKIP with `--allow-skip`); without `--sink-name`, R29 does.
- `--block-host` names the host R07/R08/R15 block. The default is `example.com`; the host must resolve from
  the box. A host that was already on the block list is left there. Otherwise the script removes its own
  entry at the end. It then checks for up to `--cleanup-wait` seconds (default 60) that the host is
  reachable through the proxy again. If it is still blocked, the script prints one line,
  `NOTE cleanup: <host> still blocked N s after removal`. That is a product finding about stale verdicts
  and does not change the exit code. It also removes any weak test user.
- What it changes on the box: creates (or deletes and creates again) its four test accounts, adds and
  removes one block-list entry, and (while R14 is open) triggers one Prometheus config reload. Wave 2: it
  enrols accounts for two-step sign-in where the box asks for it (the Setup superadmin included; the appliance
  raises one inbox notice per enrolment), resets one
  password (R10), leaves one appeal in the appeals queue (R15), creates and
  deletes one more account (R22), adds and removes block-list and allow-list entries named
  `regress-<tag>-<run token>.example` and the sink name, takes one backup and places one crafted backup file
  (R27, removed at the end), adds one port to the CONNECT port list (R29, put back), and stops every Redis
  container for `--redis-outage` seconds (R30, started again). Each cleanup step that fails prints what to do by hand.

A complete run on a Lite proof VM as the team's harness boots it (`harness/boot-aig.sh`): the management
network is `10.0.2.0/24` (Admin UI `10.0.2.15:8443` forwarded to `127.0.0.1:19843`), the data network is
`10.0.3.0/24` (proxy `10.0.3.15:80` to `29080`, enrolment `10.0.3.15:8010` to `29010`). The on-box command is
the harness's serial root shell. This is the Wave 1 proof command plus the Wave 2 inputs:

```
cd <the worktree of the commit the image was built from>
TMPDIR=/home/odinzero/vm-work/team/tmp \
/home/odinzero/vm-work/team/bin/capped -m 4G -- python3 -I tests/productization/vm/audit_regressions.py \
  --proxy http://127.0.0.1:29080 \
  --admin-url https://127.0.0.1:19843 \
  --ca-file /home/odinzero/vm-work/team/creds/<vm>/ca.crt \
  --creds /home/odinzero/vm-work/team/creds/<vm>/regress.env \
  --on-box '/home/odinzero/vm-work/team/harness/vsh.py /home/odinzero/vm-work/team/vm/<vm>/ttyS1.sock' \
  --data-http-url http://127.0.0.1:29010 \
  --browser 'node tests/productization/vm/audit_browser.cjs' \
  --client-address 10.0.3.2 \
  --sink-name sink.test \
  </dev/null
```

- `<vm>` is the VM's name (`amastan-team-proof` in Wave 1). `ca.crt` is `/opt/amastan/certs/ca.crt` copied
  from the box. `regress.env` (0600) holds `ADMIN_USER` and `ADMIN_PW` of the Setup superadmin, and
  `ADMIN_TOTP_SEED` if someone enrolled it by hand; the script adds its own keys.
- `--client-address 10.0.3.2`: the proxy forward enters the appliance on the data network, and QEMU's
  user-mode network presents the host as the `.2` address of that network. `--host-from-guest` keeps its
  default `10.0.2.2`, the host as the appliance reaches it (management network). Check the first with the
  `client_ip` of any Activity row this host caused.
- `--sink-name sink.test`: any name that the appliance's proxy resolves to `10.0.2.2`. In Wave 1 the names of
  the rebind probes came from QA's stub resolver (`tools/stub_dns.py`, run as a test container on the Envoy
  network, `SWG_PROXY_DNS_RESOLVERS=<its address>:5353` in the stack `.env`, stack restart; restore `.env`
  afterwards). Add the sink name with the single answer `10.0.2.2` to the stub's table before the run. Without
  `--sink-name` R29 FAILs "needs --sink-name".
- Run it from the root of that worktree (the `--browser` path is relative, and R12 and R15 read the console
  and block-page sources of the tree). `admin-ui/node_modules` must hold `playwright-core`
  (or name one with `AMASTAN_PLAYWRIGHT_PATH`); `node tests/productization/vm/audit_browser.cjs --find-browser`
  says which Chromium will run.
- `TMPDIR`: Chromium's profile and the CSV download go there and are removed when the hook ends. `-m 4G`
  leaves room for Chromium.
- The run takes several minutes more than in Wave 1: R28 and R30 wait for their bounds, R29 waits for the port
  list to reach the proxy, and a second sign-in of a two-step account inside one 30 s step waits for the next.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | no check failed (SKIPs only with `--allow-skip`) |
| 1 | at least one check FAILed; a check that could not decide counts as FAIL |
| 2 | input error, nothing probed (credentials file missing or not 0600, unknown `--only` ID, missing CA file, no `--proxy`/`--admin-url`) |
| 75 | from `capped`: the host is short of memory; wait and retry |

### Self-test

No appliance needed. R24 and R25 are tested twice: with a stand-in hook (the script's own logic), and with the
real `audit_browser.cjs` in headless Chromium against a small console page the fake serves (a working page
must PASS; a page that crashes, bounces the session, hides the source address or refuses the export must
FAIL). The real-browser part is skipped, with the reason, when node, `playwright-core` or a Chromium is
missing; with `AMASTAN_REQUIRE_LIVE=1` it fails instead of skipping. The fake's "vulnerable" mode is modelled on what the real r1.0.7 Lite box returned
(`reports/w1-qa-baseline-output.txt`); only R13 differs, because it fails there by design so the check
stays proven. A local fake (127.0.0.1, random ports) plays "vulnerable" (every check must FAIL)
and "fixed" (every check must PASS); unreachable targets must FAIL; on-box lines must parse with `sh -n`.
R30 on the fake: "fixed" answers the outage like the Wave 2 proof box (the filter's 503) and must PASS, as must a
box that sends the sidecar's 403 or lets the site through; a degraded verdict cached past the bound (r1.0.7, and
two fixed-box variants) must FAIL; a proxy with no usable answer, no Redis container, a failed stop or start, and
Redis not answering PING must FAIL "cannot decide"; Redis must be running again after every path, a lost on-box
answer and an interrupt included; and the cleanup's sign-in must wait out a 503 and say how long it took.

```
AMASTAN_REQUIRE_LIVE=1 /home/odinzero/vm-work/team/bin/capped -m 4G -- python3 tests/productization/vm/test_audit_regressions_selftest.py
```

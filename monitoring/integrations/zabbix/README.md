# Amastan AI-SWG: Zabbix template (7.0 LTS, to be tested)

Shows the appliance's health and alerts in your own Zabbix. It **sends nothing** to Zabbix and
changes nothing on the appliance: Zabbix polls two read-only routes with a read-only (auditor) API
token, over TLS, on the appliance's **management** address.

| File | Use |
|---|---|
| `amastan-template-7.0.yaml` | Zabbix 7.0 LTS (to be tested) |
| `amastan-template-6.0.yaml` | not supported: generated only, Zabbix 6.0 is not tested and will not be |

The 7.0 file holds two templates:

- **Amastan AI-SWG by HTTP**: the main template (link this one).
- **Amastan AI-SWG SNMP traps**: optional, for the appliance's SNMP traps (see the end of this page).

Status: not yet tested in Zabbix. Generated and unit-tested; importing into a real Zabbix 7.0 LTS
and one live poll are to be tested in Lab G.

## Before you start

1. **Management HTTPS is required.** The console must be served over HTTPS on the management
   address: `https://<management address>:8443`. Setup writes `ADMIN_UI_SCHEME=https` on every
   install, which adds `compose/admin-ui-https.yml` at start, so an appliance installed with Setup is
   already on HTTPS. If the console still answers on plain HTTP `:8080` (an older or lab install),
   turn on HTTPS first: System > Settings > Remote access, card "Admin UI HTTPS", button "Use HTTPS".
   The template has no HTTP option and never will (the token would cross the network in clear).
   **Never the data `:8443`**: it is another address (the Windows PCs' control plane) and its
   `DataPlaneGuard` answers 404 to these routes.
2. **Trust the appliance's certificate.** Zabbix checks the certificate and the host name (always;
   there is no way to turn that off). Add the appliance CA (System > Certificates in the console) to
   the trust store of the Zabbix server, or of the Zabbix proxy that polls the appliance (the system
   store, or the directory set by `SSLCALocation`). The name in `{$AMASTAN_MGMT_HOST}` must be one
   the console certificate names.
3. **A read-only token.** A superadmin creates it in the console: People > Admins > API tokens >
   Create token, role **auditor**, lifetime up to 365 days. The token is shown once. Plan its
   renewal before it expires: an expired token raises "health API not answering".

## Import and link

1. Zabbix 7.0: Data collection > Templates > Import. Choose `amastan-template-7.0.yaml`.
2. Create a host for the appliance (no agent needed; an interface is not needed for the HTTP
   template) and link **Amastan AI-SWG by HTTP**.
3. On the **host** (not the template), set the macros:

| Macro | Set to | Default |
|---|---|---|
| `{$AMASTAN_MGMT_HOST}` | management address or name | empty: nothing works until set |
| `{$AMASTAN_TOKEN}` | the auditor token, type **Secret text** | none (never in the file) |
| `{$AMASTAN_MGMT_PORT}` | console TLS port | `8443` |
| `{$AMASTAN_POLL_INTERVAL}` | poll interval, `60s` or more | `300s` |
| `{$AMASTAN_NODATA_PERIOD}` | silence before "health API not answering" | `11m` (two polls plus a minute) |
| `{$AMASTAN_TIMEOUT}` | HTTP timeout per poll | `30s` |

If you raise the poll interval, raise `{$AMASTAN_NODATA_PERIOD}` to at least twice the interval
plus a minute.

## What it reads, and what each trigger means

Two items poll the appliance every `{$AMASTAN_POLL_INTERVAL}`:

| Item | Route | Gives |
|---|---|---|
| Health answer | `GET /api/dashboard/system-health` | the console's Health page rows |
| Alert state (from Alertmanager) | `GET /admin/notifications` | active alerts through the appliance's Alertmanager view (GET /admin/notifications) |

### One trigger per alert rule, from Alertmanager

There is exactly one trigger per Prometheus alert rule of the appliance
(`monitoring/prometheus/alert-rules*.yml`), with the same severity: critical = High,
warning = Warning, info = Information. Each carries the tag `amastan_rule:<rule name>`.

**Every one of these triggers reads the rule's state from Alertmanager**, through the appliance
(the item name says "from Alertmanager"). None is recomputed in Zabbix from the Health page: the
rules use time windows and readings from every part of the appliance that a Health answer does not
carry, so a recomputed trigger could disagree with the rule.

- Counted by state only: an alert counts when Alertmanager reports it `active`. A silenced alert
  is `suppressed` and does not count, and an inhibited alert counts only by its state (Alertmanager
  normally reports it `suppressed`, so it does not count). The appliance's view does not read
  Alertmanager's `inhibitedBy` list.
- If the appliance cannot reach Alertmanager, the rule items become "not supported" and their
  triggers **keep their last state** (they never turn OK on missing data). "Amastan: alert state not
  readable" fires instead.
- Alertmanager itself has no login, so Zabbix never polls it directly.

### Health triggers

Discovered from the Health rows (the rows depend on the edition and layout). Tag
`amastan_component:<row id>`. These are **not** the alert rules; they are a second view that keeps
working when monitoring (Prometheus or Alertmanager) is down.

| Trigger | Severity |
|---|---|
| `<component>` is down (a core row: unhealthy) | High |
| optional `<component>` is down (Ops Tools or a sensor: never fails `/ready`) | Warning |
| `<component>` is not verified (unknown, or starting) | Warning |

"Not configured" and "not in this edition" are OK.

### Template triggers

| Trigger | Severity | Means |
|---|---|---|
| Amastan: health API not answering | High | no Health answer for `{$AMASTAN_NODATA_PERIOD}`: token refused, revoked or expired; the appliance's database (MongoDB) down; certificate not verified; appliance down |
| Amastan: alert state not readable (2 triggers) | High | the alert read failed, or the appliance cannot reach Alertmanager |
| Amastan: the Health answer is not readable | High | the address answered without Health rows: wrong address or port |
| Amastan: the Health answer is a stale copy | Warning | Redis or MongoDB did not answer in time; the store rows show which |
| Amastan: poll interval below the 60 s floor | High | see below |

**MongoDB outage.** The API tokens are stored in MongoDB, so while it is down the appliance refuses
every token: you get "health API not answering", not the `MongoDBDown` rule trigger.

## Poll interval: 300 s, never below 60 s

The Health route probes every component on each call; there is no cache. The default is 300 s.
Zabbix cannot refuse a macro value, so below 60 s the template stops computing every item and
raises "poll interval below the 60 s floor". The polls still reach the appliance until you fix the
macro.

## Optional: SNMP traps

The appliance can send SNMP v2c traps (System > Alerts > Where they go > SNMP traps). To receive
them, link **Amastan AI-SWG SNMP traps** to a host with an SNMP interface, and run Zabbix's SNMP
trap receiver with numeric OIDs.

- `{$AMASTAN_SNMP_TRAP_REGEX}`: the trap OID as a regular expression (default the Net-SNMP
  placeholder arc `1.3.6.1.4.1.8072.9999.9999`; change it if the appliance sets `SNMP_TRAP_OID`).
- A critical trap raises a High problem, any other a Warning. Traps are only ever "open": close the
  problem by hand.
- Traps are UDP and **may lose events**. The HTTP template is the source of truth.

## Security

- The token is read-only (auditor), one per destination, and revocable (People > Admins > API
  tokens). Revoking it raises "health API not answering" within `{$AMASTAN_NODATA_PERIOD}`.
- The token is a secret macro on the host: it is never in the template files, and Zabbix does not
  export secret values.
- TLS only, with the certificate and host name checked. Redirects are not followed, so the token
  never leaves for another address.

## Regenerate (maintainers)

The templates are generated from the alert rules. After any change to
`monitoring/prometheus/alert-rules*.yml`:

```sh
python3 scripts/integrations/gen_zabbix_template.py          # rewrite both files
python3 scripts/integrations/gen_zabbix_template.py --check  # CI: exit 1 when out of date
```

`sidecar/tests/test_w9_3_zabbix_parity.py` fails while the templates and the rule files disagree.
Design: `docs/design/w9-3-zabbix.md`.

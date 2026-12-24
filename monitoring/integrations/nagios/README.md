# Amastan AI-SWG: Nagios / Centreon / Icinga check

`check_amastan.py` reads the appliance's Health page (and, if asked, its active alerts) and answers
in the standard plugin format. Python 3.8 or later, standard library only. It changes nothing on
the appliance.

Status: unit-tested on fixtures. A live run against an appliance is proved in Lab G, not yet done.

## Before you start

- **Management HTTPS is required**: `https://<management address>:8443`. Setup writes
  `ADMIN_UI_SCHEME=https` on every install, which adds `compose/admin-ui-https.yml` at start. If the
  console still answers on plain HTTP `:8080` (an older or lab install), turn on HTTPS first: System >
  Settings > Remote access, card "Admin UI HTTPS", button "Use HTTPS" (`--insecure-http-lab` is for a
  lab only). The check prints this hint in two cases only: on a refused connection and on HTTP 404
  (the answer of the data `:8443`), both CRITICAL.
- **Never the data `:8443`**: it is another address (the Windows PCs' control plane) and its
  `DataPlaneGuard` answers 404 to these routes.
- **Certificate**: the check verifies the certificate and the host name, always. Give the appliance
  CA with `--ca-file` (System > Certificates in the console), or add it to the system store.
- **A read-only token**: a superadmin creates it in the console, People > Admins > API tokens, role
  **auditor**, lifetime up to 365 days. Store it in a file only the monitoring user can read:

```sh
install -m 0600 -o nagios -g nagios /dev/null /etc/nagios/amastan.token
# paste the token into /etc/nagios/amastan.token
```

The check refuses a token file that group or others can read (exit 3, nothing sent). The token is
never given on the command line (every user on the host can read command lines). `AMASTAN_TOKEN`
in the environment also works.

## Usage

```
check_amastan.py --url https://swg-mgmt.example.lan:8443 --token-file /etc/nagios/amastan.token \
                 --ca-file /etc/nagios/amastan-ca.pem [--timeout 30] [--with-alerts]
```

| Option | Meaning |
|---|---|
| `--url` | management console, `https://...:8443` |
| `--token-file` | file holding the auditor token (else `AMASTAN_TOKEN`) |
| `--ca-file` | PEM CA that signed the console certificate (else the system store) |
| `--timeout` | seconds per request, 1 to 120 (default 30). One request per route, never retried |
| `--with-alerts` | also read the active alerts through the appliance's Alertmanager view (GET /admin/notifications) |
| `--insecure-http-lab` | lab only: accept an `http://` URL. Prints a warning; the token then crosses the network in clear |

There is no option to skip the certificate check.

## Exit codes

| Exit | When |
|---|---|
| 0 OK | every Health row is healthy, not configured or not in this edition. `info` alerts are listed in the output but stay OK |
| 1 WARNING | a row is not verified (unknown, starting), an optional row (Ops Tools, a sensor) is down, the answer is a stale copy, or with `--with-alerts` a warning alert is active |
| 2 CRITICAL | a core row is down, the proxy is not ready, the appliance refused the token or failed (HTTP 401, 403, other 4xx, 5xx), it cannot be reached, its certificate was not verified, or it redirected; with `--with-alerts`, a critical alert is active |
| 3 UNKNOWN | the answer is not readable JSON, the request timed out, a bad option, no token, a token file readable by group or others, an `http://` URL without `--insecure-http-lab`; with `--with-alerts`, the alert state cannot be read |

Several at once: CRITICAL, then UNKNOWN, then WARNING, then OK.

HTTP 401 means the token was refused, revoked or expired, **or** the appliance's database (MongoDB,
which holds the tokens) is down.

Output: one line, then performance data, e.g.

```
AMASTAN CRITICAL - MongoDB down (unhealthy); ClamAV optional, down (unhealthy) | components=24 down=1 warning=1
```

## Nagios / Icinga 1

```
define command {
    command_name    check_amastan
    command_line    /usr/bin/python3 $USER1$/check_amastan.py --url https://$HOSTADDRESS$:8443 --token-file /etc/nagios/amastan.token --ca-file /etc/nagios/amastan-ca.pem --with-alerts
}

define service {
    use                     generic-service
    host_name               amastan-swg
    service_description     Amastan health
    check_command           check_amastan
    check_interval          5
    retry_interval          5
}
```

`$HOSTADDRESS$` must be the management address (or a name the certificate holds).

## Centreon

Configuration > Commands > Checks: add the same command line (with `$USER1$` as your plugin
directory). Then a service on the appliance host with that command, normal check interval 5
minutes.

## Poll interval

Every call makes the appliance probe each of its components: check every **5 minutes**, never
more often than once a minute.

## What `--with-alerts` reads

The active alerts through the appliance's Alertmanager view (GET /admin/notifications), with the
same token. Counted by state only: an alert counts when Alertmanager reports it `active`; a
silenced alert is `suppressed` and does not count, and an inhibited alert counts only by its state
(normally `suppressed`). Severity: `critical` is CRITICAL, `warning` (or no severity) is WARNING,
`info` is listed and stays OK. The rules themselves are not recomputed here.

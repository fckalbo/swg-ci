#!/usr/bin/env python3
"""Nagios / Centreon / Icinga check for an Amastan AI-SWG appliance (W9-3).

Reads the Health page (GET /api/dashboard/system-health) and, with --with-alerts, the active
alerts (GET /admin/notifications, read from Alertmanager by the appliance) over the management
TLS console, https://<management address>:8443, with a read-only auditor API token.

Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN. Worst of several: CRITICAL > UNKNOWN >
WARNING > OK (a state that cannot be checked outranks a warning).

- The token comes from --token-file (refused when readable by group or others) or the AMASTAN_TOKEN
  environment variable, never from the command line (visible to every user in the process list).
- The appliance must serve its console over management HTTPS (ADMIN_UI_SCHEME=https); the data
  :8443 is the wrong address. A refused connection prints that hint.
- TLS checks the certificate and the host name against --ca-file, or the system store without it.
  There is no option to skip that check. http:// is refused unless --insecure-http-lab is given.
- One request per route, with --timeout; no retry loop. Redirects are refused (the token never
  follows one) and no proxy is used.

Python 3.8+, standard library only. See README.md beside this file.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.request

OK, WARNING, CRITICAL, UNKNOWN = 0, 1, 2, 3
_LABEL = {OK: "OK", WARNING: "WARNING", CRITICAL: "CRITICAL", UNKNOWN: "UNKNOWN"}
_RANK = {OK: 0, WARNING: 1, UNKNOWN: 2, CRITICAL: 3}

HEALTH_PATH = "/api/dashboard/system-health"
ALERTS_PATH = "/admin/notifications"
DEFAULT_TIMEOUT = 30.0
MAX_BODY = 4 * 1024 * 1024

# Health row classes (the console's Health page; the Zabbix template copies these lists).
# Optional rows (Ops Tools, sensors) never fail /ready: down is a warning, not critical.
OK_STATUSES = ("healthy", "not_configured", "not_in_edition")
DOWN_STATUSES = ("unhealthy", "proxy_down")
OPTIONAL_GROUPS = ("ops", "sensor")

# Printed when the console refuses the connection or answers 404 (W9-3 review ruling R1).
MGMT_HTTPS_HINT = (
    "use the management HTTPS console https://<management address>:8443 (Setup writes ADMIN_UI_SCHEME=https, "
    "which adds compose/admin-ui-https.yml; if the console is still on plain HTTP :8080, turn on HTTPS in "
    "System > Settings > Remote access). Never the data :8443 (it answers 404 here)"
)


class _Unknown(Exception):
    """The check could not decide (bad arguments, unreadable answer, timeout)."""


class _Critical(Exception):
    """The appliance did not answer usefully (refused, server error, TLS not verified)."""


class _ArgParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # argparse would exit 2 (= CRITICAL in Nagios)
        raise _Unknown(f"bad arguments: {message}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401, ANN001
        raise _Critical(f"health API not answering: redirect {code} refused (the token never follows a redirect)")


def worst(*states: int) -> int:
    return max(states, key=lambda s: _RANK[s]) if states else OK


def component_state(row: dict) -> int:
    """OK, WARNING or CRITICAL for one Health row."""
    status = str(row.get("status") or "")
    if status in OK_STATUSES:
        return OK
    if status in DOWN_STATUSES:
        return WARNING if str(row.get("group") or "core") in OPTIONAL_GROUPS else CRITICAL
    return WARNING  # unknown, starting, or a status this check does not know: not verified


def build_ssl_context(ca_file: str | None) -> ssl.SSLContext:
    """Certificate and host name always checked; ``ca_file`` or the system store."""
    if ca_file is not None and not os.path.isfile(ca_file):
        raise _Unknown(f"CA file not found: {ca_file}")
    try:
        ctx = ssl.create_default_context(cafile=ca_file)
    except (OSError, ssl.SSLError) as exc:
        raise _Unknown(f"CA file not usable: {exc}") from exc
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _build_opener(ctx: ssl.SSLContext):
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirect(),
    )


def _read_token(path: str | None) -> str:
    if path:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError as exc:
            raise _Unknown(f"token file not readable: {exc.strerror or exc}") from exc
        with os.fdopen(fd, encoding="utf-8") as fh:
            # Checked on the open file: the mode cannot change between the check and the read.
            if os.fstat(fh.fileno()).st_mode & 0o044:
                raise _Unknown(f"token file {path} is readable by group or others: chmod 600 it (the token is refused, not read)")
            token = fh.read().strip()
    else:
        token = (os.environ.get("AMASTAN_TOKEN") or "").strip()
    if not token:
        raise _Unknown("no API token: give --token-file or set AMASTAN_TOKEN (an auditor token)")
    return token


def _is_timeout(exc: BaseException | None) -> bool:
    return isinstance(exc, (socket.timeout, TimeoutError))


def fetch_json(opener, url: str, token: str, timeout: float) -> object:
    """One GET, no retry. Raises _Critical or _Unknown with a plain-words reason."""
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        hint = " (token refused, revoked or expired, or the appliance's database is down)" if exc.code in (401, 403) else ""
        if exc.code == 404:
            hint = f" ({MGMT_HTTPS_HINT})"
        raise _Critical(f"health API not answering: HTTP {exc.code}{hint}") from None
    except urllib.error.URLError as exc:
        if _is_timeout(exc.reason):
            raise _Unknown(f"timed out after {timeout:g} s") from None
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            raise _Critical(f"TLS certificate not verified, nothing sent: {exc.reason}") from None
        if isinstance(exc.reason, ConnectionRefusedError):
            raise _Critical(f"health API not answering: connection refused; {MGMT_HTTPS_HINT}") from None
        raise _Critical(f"health API not answering: {exc.reason}") from None
    except (socket.timeout, TimeoutError):
        raise _Unknown(f"timed out after {timeout:g} s") from None
    except ssl.SSLError as exc:
        raise _Critical(f"TLS failed, nothing sent: {exc}") from None
    except ConnectionRefusedError:
        raise _Critical(f"health API not answering: connection refused; {MGMT_HTTPS_HINT}") from None
    except OSError as exc:
        raise _Critical(f"health API not answering: {exc}") from None
    if len(body) > MAX_BODY:
        raise _Unknown(f"answer larger than {MAX_BODY} bytes")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _Unknown("answer is not readable JSON") from None


def evaluate_health(body: object) -> tuple[int, list[str], dict[str, int]]:
    if not isinstance(body, dict) or not isinstance(body.get("components"), list):
        raise _Unknown("health answer has no component list")
    state, notes = OK, []
    counts = {"components": 0, "down": 0, "warning": 0}
    for row in body["components"]:
        if not isinstance(row, dict):
            raise _Unknown("health answer has an unreadable component row")
        counts["components"] += 1
        s = component_state(row)
        if s == OK:
            continue
        name = str(row.get("name") or row.get("id") or "?")
        status = str(row.get("status") or "no status")
        if s == CRITICAL:
            counts["down"] += 1
            notes.append(f"{name} down ({status})")
        else:
            counts["warning"] += 1
            optional = str(row.get("group") or "") in OPTIONAL_GROUPS and status in DOWN_STATUSES
            notes.append(f"{name} {'optional, down' if optional else 'not verified'} ({status})")
        state = worst(state, s)
    if body.get("edge_ready") is False:
        state = CRITICAL
        notes.insert(0, "proxy not ready (edge_ready false)")
    if body.get("stale_since"):
        state = worst(state, WARNING)
        notes.append(f"stale copy since {body['stale_since']} (a store does not answer)")
    return state, notes, counts


def evaluate_alerts(body: object) -> tuple[int, list[str]]:
    am = body.get("alertmanager") if isinstance(body, dict) else None
    if not isinstance(am, dict) or am.get("reachable") is not True:
        return UNKNOWN, ["alert state not readable: the appliance cannot reach Alertmanager"]
    state, notes = OK, []
    for alert in am.get("alerts") or []:
        if not isinstance(alert, dict) or alert.get("state") not in ("active", "firing"):
            continue
        sev = str(alert.get("severity") or "")
        # critical -> CRITICAL, info -> OK (listed), warning or anything else -> WARNING.
        s = {"critical": CRITICAL, "info": OK}.get(sev, WARNING)
        state = worst(state, s)
        notes.append(f"alert {alert.get('name') or '?'} ({sev or 'no severity'})")
    return state, notes


def _parser() -> argparse.ArgumentParser:
    p = _ArgParser(prog="check_amastan.py", description=__doc__.split("\n\n")[0], allow_abbrev=False)
    p.add_argument("--url", required=True, help="management console, e.g. https://swg-mgmt.example.lan:8443")
    p.add_argument("--token-file", help="file holding an auditor API token (else AMASTAN_TOKEN)")
    p.add_argument("--ca-file", help="PEM CA that signed the console certificate (else the system store)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds per request (default 30)")
    p.add_argument("--with-alerts", action="store_true", help="also read the active alerts (from Alertmanager)")
    p.add_argument(
        "--insecure-http-lab",
        action="store_true",
        help="lab only: allow an http:// URL (the token then crosses the network in clear)",
    )
    return p


def _print(state: int, notes: list[str], perf: str = "", lab_warning: bool = False) -> int:
    summary = "; ".join(notes[:6]) + (f"; +{len(notes) - 6} more" if len(notes) > 6 else "")
    if not summary:
        summary = "all components healthy"
    if lab_warning:
        summary += " [plain HTTP: lab only]"
    print(f"AMASTAN {_LABEL[state]} - {summary}" + (f" | {perf}" if perf else ""))
    for line in notes[6:]:
        print(line)
    return state


def main(argv: list[str] | None = None) -> int:
    lab_http = False
    try:
        args = _parser().parse_args(argv)
        base = str(args.url).rstrip("/")
        scheme = base.split("://", 1)[0].lower() if "://" in base else ""
        if scheme == "http":
            if not args.insecure_http_lab:
                raise _Unknown("plain HTTP refused: use the https:// management console, or --insecure-http-lab in a lab")
            lab_http = True
            print("check_amastan: WARNING: plain HTTP (--insecure-http-lab): the token crosses the network in clear", file=sys.stderr)
        elif scheme != "https":
            raise _Unknown("--url must start with https://")
        if not 1 <= args.timeout <= 120:
            raise _Unknown("--timeout must be between 1 and 120 seconds")
        token = _read_token(args.token_file)
        opener = _build_opener(build_ssl_context(args.ca_file))
        state, notes, counts = evaluate_health(fetch_json(opener, base + HEALTH_PATH, token, args.timeout))
        if args.with_alerts:
            try:
                a_state, a_notes = evaluate_alerts(fetch_json(opener, base + ALERTS_PATH, token, args.timeout))
            except (_Unknown, _Critical) as exc:
                a_state, a_notes = UNKNOWN, [f"alert state not readable: {exc}"]
            state, notes = worst(state, a_state), a_notes + notes
        perf = f"components={counts['components']} down={counts['down']} warning={counts['warning']}"
        return _print(state, notes, perf, lab_http)
    except _Critical as exc:
        return _print(CRITICAL, [str(exc)], lab_warning=lab_http)
    except _Unknown as exc:
        return _print(UNKNOWN, [str(exc)], lab_warning=lab_http)


if __name__ == "__main__":
    sys.exit(main())

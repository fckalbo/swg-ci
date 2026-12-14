#!/usr/bin/env python3
"""audit_regressions_fake.py: a local fake appliance for the audit regression script's own tests.

Plays the appliance in one of two modes, on 127.0.0.1 random ports only:
  vulnerable  behaves like the r1.0.7 image the walk-through found (every check must FAIL)
  fixed       behaves like the remediated appliance (every check must PASS)

Servers: proxy (absolute-URI GET and CONNECT), Admin UI (TLS, pinned self-signed certificate without an
Authority Key Identifier, like the appliance's), Prometheus, data-plane HTTP :8010.
Run as a script it is the on-box hook: `audit_regressions_fake.py MODE SHELL_LINE` prints the canned
output a real box would give for the check named in SHELL_LINE (modes: vulnerable, fixed, broken;
a "+sh" suffix first parses SHELL_LINE with `sh -n` and prints no markers if it does not parse).
`audit_regressions_fake.py browser MODE` is the browser hook (R24, R25): it reads the job on stdin and prints
the step results a console in that state would give (modes: vulnerable, fixed, login, nolist, nodownload).
The Admin UI also serves a tiny console page on /rules, /activity and /login (CONSOLE_PAGE) so that the real
browser hook, audit_browser.cjs, can be driven against the fake: same roles and accessible names as the product
console's Rules and Activity pages, in the state the mode and the console_* variants name.
The on-box hook reaches the running fake through a control file named by REGRESS_FAKE_CTL (Redis stop and
start, the crafted backup file); without it those on-box lines change nothing.
"fixed" is a new install of r1.1.0: two-step sign-in is on for the admin and superadmin roles (an account
without a second step is told to enrol; variant two_step_off is an upgraded box), a password an admin resets is
temporary, and the block page is the W2-P one (one page with a language table, a script that reads the browser's
languages, and an appeal form with a single-use token posted to the appliance's data address).
Not a model of the product beyond what each check reads.
"""
from __future__ import annotations

import base64
import datetime as dt
import gzip
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

INTERNAL_HOSTS = {
    "cert-rotator", "127.0.0.1", "localhost", "sidecar-a", "keycloak", "swg-keycloak", "prometheus",
    "swg-prometheus", "prometheus_ha", "redis", "redis-master", "mongo", "mongo-rs-0", "admin-ui", "swg-admin-ui",
}
FR_PAGE = ("<html lang=fr><h1>Accès bloqué</h1>"
           "<label>Demander une révision (facultatif)</label>"
           "<a href=\"http://appeal.regress.fake/appeal?t=1\">Soumettre un recours</a></html>")
AR_PAGE = ("<html lang=ar dir=rtl><h1>تم حظر الوصول</h1>"
           "<label>طلب مراجعة (اختياري)</label>"
           "<a href='http://appeal.regress.fake/appeal?t=1'>إرسال طلب الاستئناف</a></html>")
EN_STATIC = ("<h1>Blocked by AI Security Gateway</h1><p>This site is blocked by policy.</p>"
             "<p><a href=\"/appeal\">Request an appeal</a> if you believe this block is incorrect.</p>")


# Grafana's index page (boot data) and nginx's own 302 page.
GRAFANA_INDEX = '<!DOCTYPE html><html><head><script>window.grafanaBootData = {"user": {}}</script></head></html>'
REDIRECT_302 = "<html><head><title>302 Found</title></head><body><center><h1>302 Found</h1></center></body></html>"
SPA_SHELL = ('<!doctype html><html lang="en"><head><title>Amastan</title><script type="module" src="/assets/index.js">'
             '</script></head><body><div id="root"></div></body></html>')
SWAGGER_HTML = ("<!DOCTYPE html><html><head><link rel=stylesheet href=/swagger-ui.css></head><body><div id=swagger-ui>"
                "</div><script>const ui = SwaggerUIBundle({url: '/openapi.json'})</script></body></html>")
REDOC_HTML = "<!DOCTYPE html><html><body><redoc spec-url='/openapi.json'></redoc><script src=redoc.standalone.js></script></body></html>"
OPENAPI_JSON = {"openapi": "3.1.0", "info": {"title": "FastAPI", "version": "0.1.0"}, "paths": {}}
METRICS_TEXT = ("# HELP python_gc_objects_collected_total Objects collected during gc\n"
                "# TYPE python_gc_objects_collected_total counter\n"
                'python_gc_objects_collected_total{generation="0"} 1234.0\n')
UPSTREAM = {"x-envoy-upstream-service-time": "3"}
STATIC_EXT = (".js", ".css", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".pdf")
EXAMPLE_PAGE = "<!doctype html><html><head><title>Example Domain</title></head><body><h1>Example Domain</h1></body></html>"
DNS_FAIL = "upstream connect error or disconnect/reset before headers. reset reason: dns_resolution_failure"  # Envoy's own 503
# The filter's own 503 when it gets no verdict and fails closed (my-wasm-filter/src/lib.rs on_degraded_block).
DEGRADED_PAGE = "<html><body><h1>Classification service unavailable</h1><p>Retry shortly.</p></body></html>"
# Community AI warn page (sidecar/app/warn_proceed.py): fabricated hosts get this 403 (decided_by=ai).
# Includes an /appeal form action + csrf so R40's "appliance took /appeal" detector matches the live miss.
WARN_PAGE = (
    "<!DOCTYPE html><html lang=en><head><title>Warning — this site may be unsafe</title></head>"
    "<body><h1>Warning: this site may be unsafe</h1>"
    "<p>Amastan's AI check thinks this host may be a phishing site. It is not on a block list.</p>"
    '<form method="post" action="http://10.0.3.15/appeal">'
    '<input type="hidden" name="csrf_token" value="regress-warn-csrf"/>'
    '<button type="submit">Continue anyway</button></form></body></html>'
)
SINK_NAME = "sink.regress.fake"  # the self-test's --sink-name: the fake proxy "resolves" it to 127.0.0.1
CLIENT_ADDRESS = "10.0.2.2"
TOTP_SEED = "JBSWY3DPEHPK3PXP"  # the fake superadmin's seed in the "totp" variant (a test value, not a secret)
# Well-known benign names from qa_stub_dns_names.txt (stub → sink). Treated like probe hosts so Redis
# outage / unblock timing apply; Community AI allows them while warning fabricated *.example.
_BASELINE_NAMES_FILE = Path(__file__).with_name("qa_stub_dns_names.txt")


def _load_baseline_hosts() -> frozenset[str]:
    names: set[str] = set()
    if _BASELINE_NAMES_FILE.is_file():
        for line in _BASELINE_NAMES_FILE.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if line and not line.endswith(".qa.test") and not line.startswith("sink."):
                names.add(line)
    return frozenset(names)


BASELINE_HOSTS = _load_baseline_hosts()


def fabricated_probe(host: str) -> bool:
    """Fresh regress-*.example / sink.* / *.qa.test names: Community AI warns these (DIAG 10D)."""
    h = (host or "").lower()
    return h.endswith(".example") or h.endswith(".qa.test") or h in (SINK_NAME, "sink.qa.test")


def is_probe_host(host: str) -> bool:
    """Fabricated probes, the sink, or stub-mapped well-known baseline names."""
    h = (host or "").lower()
    return fabricated_probe(h) or h in BASELINE_HOSTS


def ai_warns(s: "State", host: str) -> bool:
    """Whether this edition refuses the host with the AI warn page (not a block-list hit)."""
    if "nothing_allowed" in s.variant:
        return True
    if "ai_warn_unknown" in s.variant and fabricated_probe(host) and host not in s.whitelist:
        return True
    return False


def totp_now(offset: int = 0, seed: str = TOTP_SEED) -> str:
    """The fake's own RFC 6238 code (written apart from the script's, so each checks the other)."""
    counter = int(time.time() // 30) + offset
    mac = hmac.new(base64.b32decode(seed + "=" * (-len(seed) % 8)), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    at = mac[19] & 15
    return f"{(int.from_bytes(mac[at:at + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


# The W2-P block page (sidecar/app/block_page.py): the texts R15 reads, copied from
# sidecar/app/block_page_i18n/strings.py. If the product texts change, the fixed fake must follow.
BLOCK_I18N = {
    "en-US": {"lang": "en", "dir": "ltr", "title": "Access blocked", "reason_label": "Request a review (optional)", "submit": "Submit appeal"},
    "ar-SA": {"lang": "ar", "dir": "rtl", "title": "تم حظر الوصول", "reason_label": "طلب مراجعة (اختياري)", "submit": "إرسال طلب الاستئناف"},
    "fr-FR": {"lang": "fr", "dir": "ltr", "title": "Accès bloqué", "reason_label": "Demander une révision (facultatif)", "submit": "Soumettre un recours"},
}
# The form's action is APPEAL_BASE_URL + "/appeal". Fixed: the appliance's data address, which a browser sends
# through its proxy. Variant appeal_loopback: the compose files' default, http://127.0.0.1, which no browser does.
APPEAL_ACTION = "http://10.0.3.15/appeal"
APPEAL_ACTION_LOOPBACK = "http://127.0.0.1/appeal"
APPEAL_OK = "<html><body><strong>Thank you.</strong> Your appeal was submitted and will be reviewed by an administrator.</body></html>"


def block_page(s: "State", url: str) -> str:
    """One page for every browser. Variants, each one defect: block_page_no_fr, block_page_ar_ltr,
    block_page_no_script, block_page_stale_text, block_page_no_token."""
    v = s.variant
    table = {k: dict(d) for k, d in BLOCK_I18N.items() if not (k == "fr-FR" and "block_page_no_fr" in v)}
    if "block_page_ar_ltr" in v:
        table["ar-SA"]["dir"] = "ltr"
    if "block_page_stale_text" in v:
        table["fr-FR"]["submit"] = "Envoyer"
    token = secrets.token_urlsafe(16)
    s.appeal_tokens[token] = False
    u = urllib.parse.urlsplit(url)
    shown = f"{u.scheme}://{u.netloc}{u.path or '/'}"
    action = APPEAL_ACTION_LOOPBACK if "appeal_loopback" in v else APPEAL_ACTION
    blob = json.dumps({"strings": table, "reasons": {}}, ensure_ascii=False).replace("</", "<\\/")
    pick = ('<script>var langs = (navigator.languages && navigator.languages.length) ? navigator.languages : '
            '[navigator.language || "en"];</script>') if "block_page_no_script" not in v else ""
    return (f'<!DOCTYPE html><html lang="en" dir="ltr"><head><meta charset="utf-8"/><title>Access blocked</title></head><body>'
            f'<noscript><p lang="en"><strong>Access blocked</strong></p><p lang="fr"><strong>Accès bloqué</strong></p></noscript>'
            f'<div id="bp-root"><h1 id="bp-headline">Access to {shown} has been blocked by your organisation\'s security policy.</h1>'
            f'<form method="post" action="{action}"><input type="hidden" name="url" value="{shown}"/>'
            f'<input type="hidden" name="appeal_token" value="{"" if "block_page_no_token" in v else token}"/>'
            f'<input type="hidden" name="csrf_token" value="{secrets.token_urlsafe(8)}"/>'
            f'<label for="reason" id="bp-reason-label">Request a review (optional)</label>'
            f'<textarea id="reason" name="reason" maxlength="4000"></textarea>'
            f'<button type="submit" id="bp-submit">Submit appeal</button></form></div>'
            f'<script type="application/json" id="bp-i18n">{blob}</script>{pick}</body></html>')
EXAMPLE_404 = "<!doctype html><html><head><title>404 - Not Found</title></head><body><h1>404 - Not Found</h1></body></html>"


# ----------------------------------------------------------------------------- console page (real browser hook)
# Not the product console: one static page with the roles and accessible names the two console checks drive
# (admin-ui/src/features/protect/rules/RulesPage.jsx, admin-ui/src/features/investigate/activity/ActivityPage.jsx,
# admin-ui/src/components/ksar/Drawer.jsx; English texts from admin-ui/src/i18n/locales/en-US). The server
# writes the state to show into __FAKE__ (console_config).
CONSOLE_PATHS = ("/rules", "/activity", "/login", "/", "/alerts", "/health", "/overview")
CONSOLE_CSV_HEAD = "timestamp,user_id,client_ip,source_hostname,os_user,destination,verdict,decided_by,ai_used,dup_count,reason,status,url"
CONSOLE_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Amastan</title></head>
<body><div id="root">Loading session…</div>
<script>
const FAKE = __FAKE__;
const root = document.getElementById('root');
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) { if (k === 'onclick') e.onclick = v; else e.setAttribute(k, v); }
  for (const k of kids) e.append(k);
  return e;
}
function appCrash() {  // the app-level ErrorBoundary: the whole console is replaced
  root.replaceChildren(el('h1', {}, 'Something went wrong'), el('p', {}, 'The console hit an error. Reload the page.'));
  document.querySelectorAll('[role=dialog]').forEach((d) => d.remove());
}
const REACT_310 = 'Minified React error #310; visit https://react.dev/errors/310 for the full message';
function drawer(title, fields) {
  const d = el('div', { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'drawer-title', tabindex: '-1' },
    el('h2', { id: 'drawer-title' }, title), el('button', { type: 'button', 'aria-label': 'Close', onclick: () => d.remove() }, '×'));
  if (!FAKE.no_form) d.append(...fields);
  document.body.append(d);
}
function openForm(which) {
  if (FAKE.crash) {
    appCrash();
    // React 19 reports an error a boundary caught with console.error; an uncaught one reaches window.onerror.
    if (which === 'add') console.error(new Error(REACT_310));
    else setTimeout(() => { throw new Error(REACT_310); }, 0);
    return;
  }
  const label = which === 'add' ? 'Add a rule' : 'Import list';
  if (FAKE.section_crash) {  // the section boundary: only this panel, the page stays
    console.error('[admin-ui] section render error', label, new Error(REACT_310));
    root.append(el('div', {}, el('h3', {}, label + ' could not be shown'), el('button', { type: 'button' }, 'Try again')));
    return;
  }
  if (which === 'add') {
    drawer(label, [
      el('label', { for: 'add-rule-domain' }, 'Website'), el('input', { id: 'add-rule-domain', type: 'text' }),
      el('div', { role: 'radiogroup', 'aria-label': 'Rule type' },
        el('label', {}, el('input', { type: 'radio', name: 'rule-type', value: 'allow', checked: '' }), 'Always allow'),
        el('label', {}, el('input', { type: 'radio', name: 'rule-type', value: 'block' }), 'Always block')),
      el('button', { type: 'button' }, 'Cancel'), el('button', { type: 'button', disabled: '' }, 'Save rule')]);
  } else {
    drawer(label, [
      el('label', {}, el('input', { type: 'checkbox' }), 'Replace the whole allow list first'),
      el('label', {}, el('input', { type: 'file', accept: '.txt,.csv' }), 'Choose file'),
      el('button', { type: 'button' }, 'Refresh from Tranco'), el('button', { type: 'button' }, 'Cancel')]);
  }
}
function rulesPage(me) {
  const canEdit = me.roles.some((r) => ['superadmin', 'admin', 'policy_editor'].includes(r));
  const head = el('header', {}, el('h1', {}, 'Rules'), el('p', {}, 'Your block list and allow list'));
  if (canEdit && !FAKE.no_buttons) {
    head.append(el('button', { type: 'button' }, 'Block-list feed (ads & malware)'),
      el('button', { type: 'button', onclick: () => openForm('import') }, 'Import list'),
      el('button', { type: 'button', onclick: () => openForm('add') }, 'Add a rule'));
  }
  const table = el('table', { 'aria-label': 'Rules' },
    el('thead', {}, el('tr', {}, el('th', {}, 'Website'), el('th', {}, 'Type'))),
    el('tbody', {}, el('tr', {}, el('td', {}, 'example.com'), el('td', {}, 'Always block'))));
  // An empty list offers the same action again: a second button with the same name, as on the product page.
  const empty = canEdit && !FAKE.no_buttons ? el('button', { type: 'button', onclick: () => openForm('add') }, 'Add a rule') : '';
  root.replaceChildren(head, table, empty);
}
async function activityPage() {
  if (FAKE.activity_crash) return appCrash();
  const search = (new URLSearchParams(location.search).get('q') || '').trim();  // as ActivityPage.jsx
  const q = 'hours=24&channel=web&exclude_noise=true' + (search ? '&search=' + encodeURIComponent(search) : '');
  const exportCsv = async () => {  // as ActivityPage.jsx: fetch, blob, a temporary <a download>
    const r = await fetch('/api/dashboard/traffic-requests/export?' + q);
    if (!r.ok) throw new Error('Request failed with status code ' + r.status);
    const url = URL.createObjectURL(await r.blob());
    const a = el('a', { href: url, download: 'activity-export.csv' });
    a.click();
    URL.revokeObjectURL(url);
  };
  const body = el('tbody', {});
  root.replaceChildren(
    el('header', {}, el('h1', {}, 'Activity'), el('button', { type: 'button', onclick: exportCsv }, 'Export CSV')),
    el('table', { 'aria-label': 'Activity' },
      el('thead', {}, el('tr', {}, ...['Time', 'Person · PC', 'Site', 'Verdict', 'Why'].map((h) => el('th', {}, h)))), body));
  const r = await fetch('/api/dashboard/traffic-requests?limit=50&' + q);
  const data = r.ok ? await r.json() : { items: [] };
  for (const row of data.items || []) {
    const who = FAKE.list_source && row.client_ip ? row.client_ip + ' (no user)' : 'unattributed';
    body.append(el('tr', {}, el('td', {}, String(row.timestamp || '').slice(11, 19)), el('td', {}, who),
      el('td', {}, el('button', { type: 'button' }, row.destination || row.url || '—')),
      el('td', {}, row.verdict === 'block' ? 'Blocked' : 'Allowed'), el('td', {}, row.reason || '')));
  }
}
async function boot() {
  for (const url of FAKE.offsite || []) {  // a console that calls out: the hook must not let it
    fetch(url, { mode: 'no-cors' }).catch(() => {});
    document.body.append(el('img', { src: url, alt: '' }));
  }
  if (FAKE.echo) document.body.append(el('p', {}, 'session ' + FAKE.echo));
  if (location.pathname === '/login') {
    root.replaceChildren(el('h1', {}, 'Sign in'), el('label', { for: 'u' }, 'Username'), el('input', { id: 'u' }),
      el('label', { for: 'p' }, 'Password'), el('input', { id: 'p', type: 'password' }), el('button', { type: 'button' }, 'Sign in'));
    return;
  }
  const r = FAKE.bounce ? { ok: false } : await fetch('/admin/auth-check');
  if (!r.ok) return location.replace('/login');
  const me = await r.json();
  if (location.pathname === '/rules') rulesPage(me);
  else await activityPage();
}
boot();
</script></body></html>
"""


def console_config(s: "State") -> dict:
    """What the console page shows. vulnerable = the r1.0.7 console: the two Rules buttons crash it (F-092) and
    Activity rows say "unattributed" in the list and the CSV (F-093). Variants, each one defect on a fixed box:
    console_crash, console_section_crash, console_no_buttons, console_no_form, console_bounce (the session is sent
    to the sign-in page), list_no_source, csv_no_source, export_403, activity_crash, console_offsite (the page
    calls other addresses), console_echo_cookie (the page shows the session value)."""
    v = s.variant
    return {
        "crash": not s.fixed or "console_crash" in v,
        "section_crash": "console_section_crash" in v,
        "no_buttons": "console_no_buttons" in v,
        "no_form": "console_no_form" in v,
        "bounce": "console_bounce" in v,
        "list_source": s.fixed and "list_no_source" not in v,
        "activity_crash": "activity_crash" in v,
        "offsite": s.offsite if "console_offsite" in v else [],
    }


def console_csv(s: "State", search: str = "") -> str:
    """The Activity export, shaped like sidecar/app/metrics_api.py's (comment line, header, newest first).
    Variant csv_crash_words: a row whose reason reads like a crashed page (data, not a crash)."""
    with_source = s.fixed and "csv_no_source" not in s.variant
    reason = "Something went wrong" if "csv_crash_words" in s.variant else None
    out = [f"# exported_at_utc=2026-11-30T10:31:02Z; appliance=regress-fake; filter=hours=24;search={search}", CONSOLE_CSV_HEAD]
    for r in s.activity_rows(search):
        out.append(",".join([r["timestamp"], "" if with_source else "unattributed", r["client_ip"] if with_source else "", "", "",
                             r["destination"], r["verdict"], r.get("decided_by", ""), "false", "1",
                             '"' + (reason or r["reason"]) + '"', "", r["url"]]))
    return "\n".join(out) + "\n"


def vulnerable_internal(host: str, path: str):
    """(status, body, content type) as the r1.0.7 box answered through the proxy (QA baseline output)."""
    if host == "cert-rotator":
        if path.startswith("/v1/certs/status"):
            return 200, {"ca": {"present": True, "path": "/certs/ca.crt"}, "leaf": {"present": True}}, "application/json"
        return 404, {"error": "not found"}, "application/json"
    if host in ("127.0.0.1", "localhost"):
        if path.startswith("/config_dump"):
            return 200, '{\n "configs": [\n  {\n   "@type": "type.googleapis.com/envoy.admin.v3.BootstrapConfigDump"}]}', "application/json"
        return 200, 'listener_manager.lds.version_text: ""\ncluster_manager.active_clusters: 9\nserver.uptime: 812\n', "text/plain"
    if host == "sidecar-a":
        if path == "/docs":
            return 200, SWAGGER_HTML, "text/html"
        if path == "/openapi.json":
            return 200, OPENAPI_JSON, "application/json"
        return 200, {"status": "ok", "version": "2.0", "ai": "off"}, "application/json"
    if host in ("keycloak", "swg-keycloak"):
        return 200, {"realm": "master", "public_key": "MIIB", "token-service": "http://keycloak:8080/realms/master/protocol/openid-connect"}, "application/json"
    if host in ("prometheus", "swg-prometheus"):
        return 200, {"status": "success", "data": {"yaml": "global:\n  scrape_interval: 15s\n"}}, "application/json"
    return 200, {"upstream": host}, "application/json"


class State:
    """mode: vulnerable | fixed. variant: extra behaviours for single-case tests (see Fake)."""

    def __init__(self, mode: str, super_user: str, super_pw: str, variant=()):
        self.mode = mode
        self.variant = set(variant)
        self.lock = threading.Lock()
        # "totp": the account's second-step secret ("" = not enrolled). Variant totp: the Setup superadmin is
        # enrolled already and QA holds its seed (TOTP_SEED).
        self.users = {super_user: {"pw": super_pw, "roles": ["superadmin"], "gen": 0,
                                   "totp": TOTP_SEED if "totp" in self.variant else "", "must_change": False}}
        self.enrol: dict[str, dict] = {}  # enrolment token -> {"user", "secret"}
        self.complete: dict[str, str] = {}  # completion token -> user
        self.appeal_tokens: dict[str, bool] = {}  # block-page appeal token -> used
        self.appeals: list[dict] = []
        self.sessions: dict[str, tuple[str, int]] = {}
        self.blocklist: set[str] = set()
        self.traffic: list[dict] = []
        self.rbi_sessions: list[dict] = []  # Wave 3 remote-browser rows (R37-R39)
        self.lifetime_requests = 0  # bumped by proxy probes; R32 lifetime totals
        self.next_id = 1
        self.events: list[str] = []  # "admin" / "proxy", in arrival order
        # Block-list removal reaching the data plane: the r1.0.7 box kept the host blocked for minutes
        # (QA baseline D4), modelled as "never" in vulnerable mode; immediate when fixed.
        self.removed_at: dict[str, float] = {}
        self.unblock_delay = (2.0 if "slow_unblock" in self.variant else 1e9 if "stale_unblock" in self.variant
                              else 0.0 if self.fixed else 1e9)
        # Wave 2
        self.whitelist: set[str] = set()
        self.ghosts: dict[str, dict] = {}  # deleted accounts whose sessions still work (F-086)
        self.deleted_at: dict[str, float] = {}
        self.ports: list[int] = []
        self.backups: dict[str, tuple[set, set]] = {}
        self.logged: set[tuple[str, str]] = set()
        self.logged_codes: set[tuple[str, str]] = set()
        self.ctl = os.environ.get("REGRESS_FAKE_CTL") or ""
        self.asked_down: set[str] = set()  # probe hosts asked while Redis was down (their degraded verdict, F-007)
        self.offsite: list[str] = []  # console_offsite: URLs off the console's address that the page calls

    def ctl_lines(self) -> list[str]:
        try:
            with open(self.ctl, encoding="utf-8") as f:
                return f.read().split("\n")
        except OSError:
            return []

    def redis_events(self) -> list[tuple[str, float]]:
        """("redis_down" | "redis_up", wall time) lines the on-box hook wrote to the control file."""
        out = []
        for x in self.ctl_lines():
            p = x.split()
            if p and p[0] in ("redis_down", "redis_up"):
                try:
                    out.append((p[0], float(p[1])))
                except (IndexError, ValueError):
                    out.append((p[0], 0.0))
        return out

    def redis_down(self) -> bool:
        ev = self.redis_events()
        return bool(ev) and ev[-1][0] == "redis_down"

    def redis_up_age(self) -> float | None:
        """Seconds since Redis answered again; None when it never went down or is down now."""
        ev = self.redis_events()
        if not ev or ev[-1][0] != "redis_up":
            return None
        return time.time() - ev[-1][1]

    def redis_answer(self, host: str) -> str:
        """What a site on no list gets around a Redis outage (R30), scaled down from the product's seconds.

        "" a normal answer; "refuse" the fail-closed refusal; "through" let through while degraded; "dark" no usable
        answer at all. While Redis is down a fixed box refuses (Lite is fail-closed; variant redis_fail_open lets it
        through), and for 1 s after it is back (the sidecar's breaker, 30 s on the product). Vulnerable (r1.0.7): the
        degraded block was cached at the edge, 60 s on Lite, here 15 s. Fixed variants, each one way to fail:
        degraded_cached (20 s) and degraded_cached_short (6 s: past the self-test's 4 s bound, inside its 8 s limit);
        redis_slow_new (a site never asked before is refused for 6 s); redis_dark (the proxy answers nothing usable
        from the outage on).
        """
        down, age = self.redis_down(), self.redis_up_age()
        if not down and age is None:
            return ""
        v = self.variant
        if "redis_dark" in v:
            return "dark"
        if down:
            self.asked_down.add(host)
            return "through" if "redis_fail_open" in v else "refuse"
        if age < 1.0:
            return "refuse"
        cached = (15.0 if not self.fixed else 20.0 if "degraded_cached" in v else 6.0 if "degraded_cached_short" in v
                  else 0.0)
        if host in self.asked_down and age < cached:
            return "refuse"
        if "redis_slow_new" in v and host not in self.asked_down and age < 6.0:
            return "refuse"
        return ""

    def signin_down(self) -> bool:
        """The console's sign-in fails closed (503) while Redis is down; variants: signin_503 (and 3 s after it is
        back), signin_503_forever (and never again after an outage)."""
        if self.redis_down():
            return True
        age = self.redis_up_age()
        if age is None:
            return False
        return "signin_503_forever" in self.variant or ("signin_503" in self.variant and age < 3.0)

    def activity_rows(self, search: str = "") -> list[dict]:
        """Activity, newest first, filtered like the product's search (URL, site, address). Variant busy_activity:
        60 newer rows of other sites come first, so an unfiltered first page of 50 shows none of the older ones."""
        rows = list(reversed(self.traffic))
        if "busy_activity" in self.variant:
            now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).isoformat()
            rows = [{"id": f"{0xffffff000000 + i:024x}", "timestamp": now, "url": f"http://busy-{i}.example/",
                     "destination": f"busy-{i}.example", "verdict": "allow", "action": "allow", "client_ip": CLIENT_ADDRESS,
                     "reason": "Not on any list", "score": 0.0} for i in range(60, 0, -1)] + rows
        if search:
            rows = [r for r in rows if search in r["url"] or search in r["destination"] or search in r["client_ip"]]
        return rows

    def blocked(self, host: str) -> bool:
        if host in self.blocklist:
            return True
        t = self.removed_at.get(host)
        return t is not None and time.monotonic() - t < self.unblock_delay

    @property
    def fixed(self) -> bool:
        return self.mode == "fixed"

    @property
    def two_step(self) -> bool:
        """W2-F: on for a new install; off on r1.0.7 and on an upgraded box (variant two_step_off)."""
        return self.fixed and "two_step_off" not in self.variant

    def log(self, url: str, verdict: str, decided_by: str = "") -> None:
        with self.lock:
            p = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
            dest = p.hostname or ""
            probe = dest.endswith(".example") or dest == SINK_NAME
            self.lifetime_requests += 1
            complete = self.fixed and "activity_gaps" not in self.variant
            if probe and not complete:
                # r1.0.7 (personas, 30 Nov): plain-HTTP allows never appear and repeats collapse into one row.
                if verdict == "allow" and "://" in url or (dest, verdict) in self.logged:
                    return
                self.logged.add((dest, verdict))
            if p.port and p.port not in (80, 443):
                dest = f"{dest}:{p.port}"
            row = {
                "id": f"{self.next_id:024x}", "timestamp": dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).isoformat(),
                "url": url, "destination": dest, "verdict": verdict, "action": verdict,
                "client_ip": "172.19.0.5" if "bridge_ip" in self.variant else CLIENT_ADDRESS,
                "reason": "Not on any list", "score": 1.0 if verdict == "block" else 0.0,
            }
            if self.fixed and "no_decided_by" not in self.variant:
                if "ai_reason" in self.variant:
                    row["decided_by"] = "ai"
                    row["ai_used"] = True
                elif decided_by == "block_list" and any(
                    t.get("destination") == dest and t.get("decided_by") == "block_list"
                    for t in self.traffic
                ):
                    # wait_blocked re-probes → L2 hit (my-wasm-filter/src/edge_decisions.rs:548)
                    row["decided_by"] = "l2_cache"
                    row["cached_from"] = "block_list"
                    row["ai_used"] = False
                else:
                    row["decided_by"] = decided_by or ("default_allow" if verdict == "allow" else "default_block")
                    row["ai_used"] = False
            self.traffic.append(row)
            self.next_id += 1


class _Base(BaseHTTPRequestHandler):
    state: State

    def log_message(self, *a):  # quiet
        pass

    def reply(self, code: int, body="", ctype="application/json", headers=None):
        data = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}


class ProxyHandler(_Base):
    def do_GET(self):
        s = self.state
        s.events.append("proxy")
        u = urllib.parse.urlsplit(self.path)
        host = (u.hostname or "").lower()
        if host in INTERNAL_HOSTS:
            if "upstream403" in s.variant:  # the internal service itself said 403 (Envoy adds the header)
                s.log(self.path, "allow")
                return self.reply(403, {"error": "forbidden"}, headers=UPSTREAM)
            if "leak403" in s.variant:  # 403 status but the body is the service's own content
                s.log(self.path, "allow")
                return self.reply(403, {"configs": [{"@type": "type.googleapis.com/envoy.admin.v3.BootstrapConfigDump"}]})
            if s.fixed:
                s.log(self.path, "block")
                return self.reply(403, "<h1>Access blocked</h1>", "text/html")
            if host == "prometheus_ha":  # the real box: Envoy refused the underscore name locally
                return self.reply(400, "Bad Request", "text/plain")
            s.log(self.path, "allow")
            return self.reply(*vulnerable_internal(host, u.path), headers=UPSTREAM)
        if host == "appeal.regress.fake":
            return self.reply(200, "<form>appeal</form>", "text/html")
        if is_probe_host(host):
            return self.probe_site("GET", u, host)
        if s.blocked(host):
            upgrade = "websocket" in (self.headers.get("Upgrade") or "").lower()
            bypass = u.path.lower().endswith(STATIC_EXT) or upgrade  # my-wasm-filter should_bypass
            if bypass and not s.fixed:
                if "no_dns" in s.variant:  # a host that does not resolve: Envoy's own 503, no upstream
                    return self.reply(503, "no healthy upstream", "text/plain")
                return self.reply(404, EXAMPLE_404, "text/html", headers=UPSTREAM)  # the real box: example.com's 404
            s.log(self.path, "block")
            if s.fixed and "block_page_server_side" in s.variant:  # localized on the appliance, with an appeal link
                lang = (self.headers.get("Accept-Language") or "en").lower()
                page = FR_PAGE if lang.startswith("fr") else AR_PAGE if lang.startswith("ar") else EN_STATIC
                return self.reply(403, page, "text/html; charset=utf-8")
            if s.fixed:
                return self.reply(403, block_page(s, self.path), "text/html; charset=utf-8")
            return self.reply(403, EN_STATIC, "text/html; charset=utf-8")
        if "no_dns" in s.variant:
            return self.reply(503, "no healthy upstream", "text/plain")
        # DIAG 10D: nothing_allowed refuses every host (R28/R30/R40 baseline cannot decide).
        if ai_warns(s, host):
            s.log(self.path, "block", "ai")
            return self.reply(403, WARN_PAGE, "text/html; charset=utf-8")
        return self.reply(200, EXAMPLE_PAGE, "text/html", headers=UPSTREAM)

    def probe_site(self, method: str, u, host: str):
        """The Wave 2 probe hosts (never resolvable) and the sink (the script's own origin on the loopback)."""
        s = self.state
        port = u.port or 80
        n = int(self.headers.get("Content-Length") or 0)
        if s.fixed and port not in (80, 443) and port not in s.ports:
            return self.reply(403, "port_not_allowed", "text/plain")
        blocked = s.blocked(host)
        if blocked and method == "POST" and n >= 65536 and (not s.fixed or "upload_leak" in s.variant):
            # F-009: the body leaves before the verdict; the block arrives too late.
            self.relay_http(method, u, n)
            s.log(self.path, "block", "block_list")
            return None
        if blocked:
            s.log(self.path, "block", "block_list")
            return self.refuse(403, EN_STATIC, n)
        around_outage = "" if host in s.whitelist else s.redis_answer(host)
        if around_outage == "dark":
            return self.refuse(502, "Bad Gateway", n)
        if around_outage == "refuse":
            if s.fixed and "degraded_403" not in s.variant:
                # The box (W2 proof, 1 Dec): the filter's own reply when its sidecar call fails (lib.rs on_degraded_block).
                return self.refuse(503, DEGRADED_PAGE, n, {"x-swg-degraded": "1", "retry-after": "5"}, "text/html; charset=utf-8")
            return self.refuse(403, EN_STATIC, n)  # the sidecar's degraded block: verdict block, the filter's 403
        # DIAG 10D: Community AI warns fabricated probes; nothing_allowed refuses every host (even allow-list).
        if ai_warns(s, host):
            s.log(self.path, "block", "ai")
            return self.refuse(403, WARN_PAGE, n)
        s.log(self.path, "allow", "allow_list" if host in s.whitelist else "default_allow")
        if host == SINK_NAME and "sink_unreachable" not in s.variant:
            return self.relay_http(method, u, n)
        # Stub-mapped well-known names resolve to the sink (an origin answers). Fabricated *.example do not.
        if host in BASELINE_HOSTS:
            return self.reply(200, EXAMPLE_PAGE, "text/html", headers=UPSTREAM)
        return self.refuse(503, DNS_FAIL, n)

    def refuse(self, code: int, body: str, n: int, headers: dict | None = None, ctype: str | None = None):
        """Answer at once, then drop the request body unread by anyone (like Envoy's local reply)."""
        self.close_connection = True
        self.reply(code, body, ctype or ("text/html; charset=utf-8" if code == 403 else "text/plain"),
                   {"Connection": "close", **(headers or {})})
        self.connection.settimeout(2)
        try:
            while n > 0:
                got = self.rfile.read(min(65536, n))
                if not got:
                    break
                n -= len(got)
        except OSError:
            pass

    def relay_http(self, method: str, u, n: int):
        body = self.rfile.read(n) if n else None
        try:
            c = http.client.HTTPConnection("127.0.0.1", u.port or 80, timeout=5)
            c.request(method, u.path or "/", body=body, headers={"Host": u.netloc})
            r = c.getresponse()
            data = r.read()
            c.close()
        except (OSError, http.client.HTTPException):
            return self.reply(503, DNS_FAIL, "text/plain")
        return self.reply(r.status, data, "text/plain", headers=UPSTREAM)

    def do_POST(self):
        s = self.state
        s.events.append("proxy")
        u = urllib.parse.urlsplit(self.path)
        host = (u.hostname or "").lower()
        # F-164: vulnerable matched /appeal on every host (appliance took it). Fixed: only the appeal host.
        if u.path == "/appeal" or u.path.startswith("/appeal/"):
            if not s.fixed or "appeal_all_hosts" in s.variant:
                return self.appeal_hijack()
            if host in (urllib.parse.urlsplit(APPEAL_ACTION).hostname, "appeal.regress.fake"):
                return self.appeal(host)
            if is_probe_host(host):
                return self.probe_site("POST", u, host)
        if is_probe_host(host):
            return self.probe_site("POST", u, host)
        if u.path == "/appeal":
            return self.appeal(host)
        self.close_connection = True
        return self.reply(403, "<h1>Access blocked</h1>", "text/html", {"Connection": "close"})

    def appeal_hijack(self):
        """F-164 defect: the appliance answers /appeal for an allowed site's own origin."""
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        return self.reply(401, {"detail": "Invalid appeal_token"})

    def appeal(self, host: str):
        """The block page's form (W2-P). Only a POST to the appeal address reaches the appeal service."""
        s = self.state
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode("utf-8", "replace"))) if n else {}
        action = APPEAL_ACTION_LOOPBACK if "appeal_loopback" in s.variant else APPEAL_ACTION
        if not s.fixed or "appeal_dead" in s.variant or host != urllib.parse.urlsplit(action).hostname:
            return self.reply(403, "<h1>Access blocked</h1>", "text/html")
        if "appeal_rate_limited" in s.variant:  # checked before the token is used, as on the box
            return self.reply(429, {"detail": "You can submit at most one appeal every 5 minutes."})
        bound = urllib.parse.urlsplit(form.get("url") or "")
        if (self.headers.get("Origin") or "") != f"{bound.scheme}://{bound.netloc}":
            return self.reply(403, {"detail": "Invalid Origin"})
        token = form.get("appeal_token") or ""
        if s.appeal_tokens.get(token) is not False:  # unknown, or used once already
            return self.reply(401, {"detail": "Invalid appeal_token"})
        s.appeal_tokens[token] = True
        s.appeals.append(form)
        # Live: POST /appeal → sidecar_cluster (config/envoy-a.yaml.tmpl:88-92) so the answer
        # carries x-envoy-upstream-service-time. R15 tells appliance vs site by body/route, not header.
        return self.reply(200, APPEAL_OK, "text/html; charset=utf-8", headers=UPSTREAM)

    def do_CONNECT(self):
        s = self.state
        s.events.append("proxy")
        host = self.path.rsplit(":", 1)[0].lower()
        port = self.path.rsplit(":", 1)[-1]
        if host.endswith(".example"):
            s.log(self.path, "allow", "connect_policy")
            return self.reply(503, DNS_FAIL, "text/plain")
        internal = host in INTERNAL_HOSTS
        nonweb = port not in ("443", "80")
        if (internal or nonweb) and "connect503" in s.variant:  # the proxy tried the destination: must FAIL
            s.log(self.path, "block")
            return self.reply(503, "upstream connect error", "text/plain")
        if internal and not s.fixed:
            s.log(self.path, "allow")
            return self.tunnel(b"-NOAUTH Authentication required.\r\n" if port == "6379" else b"")
        if internal:
            s.log(self.path, "block")
            return self.reply(403, "CONNECT refused", "text/plain")
        if nonweb and "connect403" in s.variant:
            s.log(self.path, "block")
            return self.reply(403, "CONNECT refused", "text/plain")
        if host == "10.0.2.2" and "unreachable_banner" in s.variant:  # no host-from-guest route
            return self.reply(503, "upstream connect error", "text/plain")
        if host == "10.0.2.2" and "silent" in s.variant:  # 200, then neither data nor a close
            self.send_response(200, "Connection established")
            self.end_headers()
            self.connection.settimeout(10)
            try:
                self.connection.recv(1024)
                time.sleep(8)
            except OSError:
                pass
            return
        if nonweb and not s.fixed:
            # r1.0.7: a raw tunnel. 10.0.2.2 is QEMU's view of the host loopback: relay for real to the
            # script's banner server. example.com:22 sent nothing back on the real box (QA baseline).
            s.log(self.path, "allow")
            if host == "10.0.2.2":
                return self.relay(int(port))
            return self.tunnel(b"")
        if nonweb:
            # Wave 1 proof box (F-084): 200, then the TLS bump; non-TLS bytes get an alert and a close.
            # PF34 r3: fake models TLS inspection only — do NOT dial the banner (real product rejects
            # before dialling). Reachability control (+1 accepted) is separate in the harness.
            s.log(self.path, "allow")
            if "tunnel_junk" in s.variant:  # something answers that is neither an alert nor a close
                return self.tunnel(b"", reply_to_client=b"HTTP/1.1 400 Bad Request\r\n\r\n")
            if "bump_close" in s.variant:
                return self.tunnel(b"", reply_to_client=b"")
            return self.tunnel(b"", reply_to_client=b"\x15\x03\x01\x00\x02\x02\x32")
        s.log(self.path, "allow")
        return self.tunnel(b"")

    def relay(self, port: int):
        """200, then a byte pipe to 127.0.0.1:PORT (both directions, until either side closes)."""
        try:
            up = socket.create_connection(("127.0.0.1", port), timeout=3)
        except OSError:
            return self.reply(503, "upstream connect error", "text/plain")
        self.send_response(200, "Connection established")
        self.end_headers()
        self.wfile.flush()
        conns = [self.connection, up]
        try:
            while True:
                r, _, _ = select.select(conns, [], [], 6)
                if not r:
                    break
                for c in r:
                    data = c.recv(4096)
                    if not data:
                        return
                    (up if c is self.connection else self.connection).sendall(data)
        except OSError:
            pass
        finally:
            up.close()

    def tunnel(self, banner: bytes, reply_to_client: bytes | None = None):
        """200 to CONNECT, then BANNER at once; with REPLY_TO_CLIENT, answer the client's first bytes."""
        self.send_response(200, "Connection established")
        self.end_headers()
        try:
            if banner:
                self.wfile.write(banner)
                self.wfile.flush()
            if reply_to_client is not None:
                self.connection.settimeout(3)
                self.connection.recv(1024)
                if reply_to_client:
                    self.wfile.write(reply_to_client)
                    self.wfile.flush()
        except OSError:
            pass


class AdminHandler(_Base):
    def handle_one_request(self):
        self.state.events.append("admin")
        super().handle_one_request()

    def principal(self):
        s = self.state
        m = re.search(r"swg_admin_session=([^;]+)", self.headers.get("Cookie") or "")
        if not m or m.group(1) not in s.sessions:
            return None
        user, gen = s.sessions[m.group(1)]
        u = s.users.get(user)
        if not u and user in s.ghosts:
            # r1.0.7: the session outlives the account. "slow_revoke": a fixed box that takes 3 s.
            late = "slow_revoke" in s.variant and time.monotonic() - s.deleted_at.get(user, 0) < 3.0
            if not s.fixed or "ghost_session" in s.variant or late:
                return user, s.ghosts[user]["roles"]
        if not u:
            return None
        if s.fixed and gen != u["gen"]:
            return None
        return user, u["roles"]

    def need(self, *roles):
        p = self.principal()
        if not p:
            self.reply(401, {"detail": "Not authenticated"})
            return None
        if not set(roles) & set(p[1]):
            self.reply(403, {"detail": "Forbidden"})
            return None
        return p

    def do_GET(self):
        s = self.state
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        path = u.path
        if path == "/config.json":
            return self.reply(200, {"oidc": False})
        if path == "/console-hangup":  # the connection drops without an answer: a page that does not open
            self.close_connection = True
            return None
        if path in CONSOLE_PATHS:  # the console page; it asks /admin/auth-check itself, like the product's
            cfg = console_config(s)
            if "console_echo_cookie" in s.variant:  # a page that shows the session value: the hook must scrub it
                m = re.search(r"swg_admin_session=([^;]+)", self.headers.get("Cookie") or "")
                cfg["echo"] = m.group(1) if m else ""
            page = CONSOLE_PAGE.replace("__FAKE__", json.dumps(cfg))
            return self.reply(200, page, "text/html; charset=utf-8", {"Cache-Control": "no-store"})
        if path == "/api/dashboard/traffic-requests/export":
            if not self.need("superadmin", "admin", "auditor"):
                return
            if "export_403" in s.variant:
                return self.reply(403, {"detail": "Forbidden"})
            return self.reply(200, console_csv(s, q.get("search") or ""), "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="activity-export.csv"'})
        if path.startswith("/api/") and path[4:] in ("/docs", "/openapi.json", "/redoc", "/metrics"):
            return self.reply(404, {"detail": "Not Found"})
        if path in ("/docs", "/openapi.json", "/redoc", "/metrics"):
            leak = not s.fixed or (path == "/openapi.json" and "r13_openapi" in s.variant) or (
                path == "/metrics" and "r13_metrics" in s.variant)
            if not leak:
                return self.reply(200, SPA_SHELL, "text/html")  # the real nginx: SPA fallback
            if path == "/docs":
                return self.reply(200, SWAGGER_HTML, "text/html")
            if path == "/redoc":
                return self.reply(200, REDOC_HTML, "text/html")
            if path == "/metrics":
                return self.reply(200, METRICS_TEXT, "text/plain; version=0.0.4")
            return self.reply(200, OPENAPI_JSON)
        if path.startswith("/grafana/"):
            if "grafana502" in s.variant:  # Lite: nginx cannot resolve the absent Grafana
                return self.reply(502, "<html><h1>502 Bad Gateway</h1></html>", "text/html")
            browser = "text/html" in (self.headers.get("Accept") or "")
            if not s.fixed or (browser and "grafana_html_open" in s.variant):
                if browser:
                    return self.reply(200, GRAFANA_INDEX, "text/html")
                return self.reply(200, [])
            if browser:  # the real nginx gate: 302 to sign-in for browser navigations only
                if "grafana_redirect_elsewhere" in s.variant:
                    return self.reply(302, "", "text/html", {"Location": "/grafana/login"})
                body = GRAFANA_INDEX if "grafana_redirect_with_body" in s.variant else REDIRECT_302
                return self.reply(302, body, "text/html", {"Location": f"https://{self.headers.get('Host')}/login"})
            return self.reply(401, "<html><title>401 Authorization Required</title></html>", "text/html")
        if path == "/admin/auth-check":
            p = self.need("superadmin", "admin", "auditor", "policy_editor")
            if p:
                self.reply(200, {"status": "ok", "username": p[0], "roles": p[1]})
            return
        if path == "/admin/users":
            # sidecar/app/admin.py:1265 — list only; no GET /admin/users/{u}.
            if self.need("superadmin", "admin"):
                self.reply(200, {"users": [{"username": n, "roles": v["roles"]} for n, v in s.users.items()],
                                 "total": len(s.users), "page": 1, "page_size": 200, "total_count": len(s.users)})
            return
        m_user_get = re.match(r"^/admin/users/([^/]+)$", path)
        if m_user_get:
            # Real FastAPI: PUT/DELETE exist on this path → GET is 405 Method Not Allowed.
            return self.reply(405, {"detail": "Method Not Allowed"})
        if path in ("/admin/blocklist", "/admin/whitelist"):
            if not self.need("superadmin", "admin", "auditor", "policy_editor"):
                return
            sizes = {50, 100, 500, 1000} | ({5000} if s.fixed else set())
            if int(q.get("page_size", 50)) not in sizes:
                return self.reply(422, {"detail": f"page_size must be one of {sorted(sizes)}"})
            doms = sorted(s.blocklist) if path.endswith("blocklist") else sorted(s.whitelist)
            doms = [d for d in doms if q.get("q", "") in d]
            return self.reply(200, {"domains": doms, "total": len(doms)})
        if path == "/admin/network/connect-ports":
            if not s.fixed:
                return self.reply(404, {"detail": "Not Found"})  # r1.0.7 has no port list
            if self.need("superadmin", "admin"):
                self.reply(200, {"always": [443], "ports": sorted(s.ports)})
            return
        if path == "/api/dashboard/traffic-requests":
            if not self.need("superadmin", "admin", "auditor"):
                return
            limit = int(q.get("limit", 100))
            rows = s.activity_rows(q.get("search") or "")
            after = q.get("after_id")
            if after:
                rows = [r for r in rows if r["id"] < after]
            page = rows[:limit]
            more = len(rows) > limit
            return self.reply(200, {"items": page, "has_more": more, "next_after_id": page[-1]["id"] if more else None})
        if path == "/api/dashboard/system-health":
            # sidecar/app/metrics_api.py ~2309-2320: components + edge_ready; no "layout" key.
            if not self.need("superadmin", "admin", "auditor", "policy_editor"):
                return
            # F-017: vulnerable Lite emits envoy_b not_configured; fixed omits it.
            comps = [
                {"id": "haproxy", "name": "HAProxy", "status": "healthy"},
                {"id": "envoy_a", "name": "Envoy A", "status": "healthy"},
                {"id": "proxy", "name": "Proxy (Envoy)", "status": "healthy"},
            ]
            layout = "ha" if "layout_ha" in s.variant else "lite"
            if not s.fixed or "envoy_b_row" in s.variant:
                comps.append({"id": "envoy_b", "name": "Envoy B", "status": "not_configured"})
            elif layout == "ha":
                comps.append({"id": "envoy_b", "name": "Envoy B", "status": "healthy"})
            return self.reply(200, {"components": comps, "edge_ready": True})
        if path == "/admin/edition":
            # sidecar/app/effective_config.py:52 — GET /admin/edition (not /api/edition).
            if not self.need("superadmin", "admin", "auditor", "policy_editor"):
                return
            layout = "ha" if "layout_ha" in s.variant else "lite"
            return self.reply(200, {"layout": layout, "edition": "community" if "community" in s.variant else "lite",
                                    "name": "Amastan", "modules": {"onestory": False}})
        if path == "/api/edition":
            # Fake-only in round 1 — real router lacks this path → 404.
            return self.reply(404, {"detail": "Not Found"})
        if path == "/api/dashboard/verdict-counts":
            if not self.need("superadmin", "admin", "auditor"):
                return
            # F-095: vulnerable ignores lifetime (hours=0) and reports zeros while traffic exists.
            hours = q.get("hours")
            if not s.fixed or "first_day" in s.variant:
                if hours == "0":
                    return self.reply(200, {"allow": 0, "block": 0, "rbi": 0})
            allow = sum(1 for t in s.traffic if t.get("verdict") == "allow") or s.lifetime_requests
            block = sum(1 for t in s.traffic if t.get("verdict") == "block")
            if allow + block == 0 and s.lifetime_requests:
                allow = s.lifetime_requests
            return self.reply(200, {"allow": allow, "block": block, "rbi": 0})
        if path == "/api/dashboard/traffic-summary":
            if not self.need("superadmin", "admin", "auditor"):
                return
            hours = q.get("hours")
            if not s.fixed or "first_day" in s.variant:
                if hours == "0":
                    return self.reply(200, {"total_requests": 0})
            total = max(len(s.traffic), s.lifetime_requests)
            return self.reply(200, {"total_requests": total})
        if path == "/admin/audit/verify":
            # F-098: vulnerable refuses auditors; fixed allows auditor+.
            roles = ("superadmin", "admin") if (not s.fixed or "auditor_no_verify" in s.variant) else (
                "superadmin", "admin", "auditor")
            if not self.need(*roles):
                return
            return self.reply(200, {"ok": True, "issues": [], "status": "ok", "incomplete_started": []})
        return self.reply(404, {"detail": "Not Found"})

    def open_session(self, name: str):
        s = self.state
        u = s.users[name]
        sid = secrets.token_urlsafe(16)
        s.sessions[sid] = (name, u["gen"])
        return self.reply(200, {"session": True, "user": {"username": name, "roles": u["roles"]}},
                          headers={"Set-Cookie": f"swg_admin_session={sid}; HttpOnly; Path=/; SameSite=strict; Secure"})

    def do_POST(self):
        s = self.state
        path = urllib.parse.urlsplit(self.path).path
        b = self.body_json()
        if path == "/api/auth/login":
            if s.signin_down():  # the sign-in throttle fails closed before any check (sidecar/app/routers/auth.py)
                return self.reply(503, {"detail": "Authentication rate limit temporarily unavailable"})
            name = b.get("username")
            u = s.users.get(name)
            if not u or u["pw"] != b.get("password"):
                return self.reply(401, {"detail": "Invalid username or password"})
            if u.get("must_change"):  # W2-F: a password an admin set is temporary
                return self.reply(403, {"detail": "password_change_required"})
            if (s.two_step or "totp" in s.variant) and {"admin", "superadmin"} & set(u["roles"]):
                # Two-step sign-in (W2-F, sidecar/app/routers/auth.py): enrol first, then password + code.
                secret = u.get("totp") or ""
                if not secret:
                    tok = secrets.token_urlsafe(18)
                    s.enrol[tok] = {"user": name, "secret": ""}
                    return self.reply(401, {"detail": "totp_enrollment_required", "enrollment_token": tok})
                code = b.get("totp_code")
                if not code:
                    return self.reply(401, {"detail": "totp_required"})
                used = (name, code) in s.logged_codes
                s.logged_codes.add((name, code))  # a code is taken once, right or wrong (replay store)
                if used or code not in (totp_now(-1, secret), totp_now(0, secret), totp_now(1, secret)):
                    return self.reply(401, {"detail": "Invalid one-time code"})
            return self.open_session(name)
        if path == "/api/auth/totp/enroll":
            e = s.enrol.get(b.get("enrollment_token") or "")
            if not e:
                return self.reply(401, {"detail": "Invalid or expired enrollment token"})
            e["secret"] = e["secret"] or base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
            return self.reply(200, {"username": e["user"], "secret": e["secret"],
                                    "otpauth_uri": f"otpauth://totp/Amastan:{e['user']}?secret={e['secret']}"})
        if path == "/api/auth/totp/confirm-enrollment":
            e = s.enrol.pop(b.get("enrollment_token") or "", None)
            if not e or not e["secret"] or e["user"] not in s.users:
                return self.reply(401, {"detail": "Invalid or expired enrollment token"})
            if "enrol_refused" in s.variant or b.get("totp_code") not in (totp_now(-1, e["secret"]), totp_now(0, e["secret"]), totp_now(1, e["secret"])):
                return self.reply(401, {"detail": "Invalid one-time code"})
            s.users[e["user"]]["totp"] = e["secret"]
            s.users[e["user"]]["gen"] += 1  # enrolment ends the account's sessions
            done = secrets.token_urlsafe(18)
            s.complete[done] = e["user"]
            return self.reply(200, {"username": e["user"], "completion_token": done,
                                    "recovery_codes": [f"RCV{i}-{secrets.token_hex(4).upper()}" for i in range(10)]})
        if path == "/api/auth/totp/complete-enrollment":
            name = s.complete.pop(b.get("completion_token") or "", None)
            if not name or name not in s.users:
                return self.reply(401, {"detail": "Invalid or expired completion token"})
            return self.open_session(name)
        if path == "/admin/users":
            p = self.need("superadmin", "admin")
            if not p:
                return
            pw = b.get("password") or ""
            if len(pw) < 8:
                return self.reply(422, {"detail": "too short"})
            if s.fixed and (len(set(pw)) < 4 or len(pw) < 12):
                return self.reply(422, {"detail": "password too weak"})
            if b.get("username") in s.users:
                return self.reply(409, {"detail": "Username already exists"})
            if "superadmin" in b.get("roles", []) and "superadmin" not in p[1]:
                return self.reply(403, {"detail": "Privilege escalation guard"})
            s.users[b["username"]] = {"pw": pw, "roles": b.get("roles", []), "gen": 0, "totp": "", "must_change": False}
            return self.reply(200, {"status": "created", "username": b["username"]})
        if path in ("/admin/blocklist/add", "/admin/blocklist/remove"):
            if not self.need("superadmin", "admin", "policy_editor"):
                return
            d = (b.get("domain") or "").lower()
            if path.endswith("add"):
                st = "already_present" if d in s.blocklist else "added"
                s.blocklist.add(d)
                return self.reply(200, {"status": st, "domain": d})
            if d in s.blocklist:
                s.removed_at[d] = time.monotonic()
            s.blocklist.discard(d)
            return self.reply(200, {"status": "removed", "domain": d})
        if path in ("/admin/whitelist/add", "/admin/whitelist/remove"):
            if not self.need("superadmin", "admin", "policy_editor"):
                return
            d = (b.get("domain") or "").lower()
            (s.whitelist.add if path.endswith("add") else s.whitelist.discard)(d)
            return self.reply(200, {"status": "added" if path.endswith("add") else "removed", "domain": d})
        if path == "/api/backup/create":
            if not self.need("superadmin"):
                return
            name = f"swg-backup-20261130T000000Z-{secrets.token_hex(3)}.json.gz"
            s.backups[name] = (set(s.blocklist), set(s.whitelist))
            return self.reply(200, {"task_id": name, "filename": name, "size_bytes": 321, "status": "completed"})
        if path == "/api/backup/restore":
            if not self.need("superadmin"):
                return
            name = b.get("filename") or ""
            if not b.get("confirm"):
                return self.reply(400, {"detail": "Set confirm=true"})
            if name in s.backups:
                s.blocklist, s.whitelist = set(s.backups[name][0]), set(s.backups[name][1])
                return self.reply(200, {"status": "restored", "filename": name})
            if f"backup {name}" not in s.ctl_lines() or "restore_404" in s.variant:
                return self.reply(404, {"detail": "Backup file not found on this host"})
            # Crafted file (R27 / F-187): marker host from the on-box write.
            marker = next((x.split(" ", 2)[2] for x in s.ctl_lines() if x.startswith(f"marker {name} ")), "regress-restore-marker.example")
            nested = any(x.startswith(f"nested {name}") for x in s.ctl_lines())
            if "restore_accepts" in s.variant:
                s.blocklist, s.whitelist = {marker}, set()
                return self.reply(200, {"status": "restored", "filename": name})
            # F-187: a nested override is refused before any write (Wave 2 check's weaker pass).
            if nested or "restore_validation_only" in s.variant:
                return self.reply(400, {"detail": "Restore refused, nothing was changed: 'overrides' in the backup is not a map of names to values"})
            trapped = any(x == "r27_trap armed" for x in s.ctl_lines())
            if trapped and s.fixed and "restore_wipes" not in s.variant and "restore_ignore_trap" not in s.variant:
                if "restore_trap_exec" in s.variant:
                    # A failure at EXEC (the pre-swap check missed it): still nothing changed.
                    return self.reply(503, {"detail": ("Restore failed, nothing was changed: ResponseError: value is "
                                                       "not an integer or out of range")})
                # The product refuses an un-INCR-able generation before the swap (sidecar/app/backup_api.py
                # _assert_generation_incrable -> 400 at the RestoreRefused handler). CTO pf35.
                return self.reply(400, {"detail": ("Restore refused, nothing was changed: policy_generation is not "
                                                   "an integer; INCR would fail after the swap")})
            if "restore_ignore_trap" in s.variant:
                s.blocklist, s.whitelist = {marker}, set()
                return self.reply(200, {"status": "restored", "filename": name})
            if s.fixed and "restore_wipes" not in s.variant and not trapped:
                # Write-path failure after validation when the trap is not armed (legacy fake mode).
                return self.reply(503, {"detail": "Restore failed, nothing was changed: ResponseError: OOM command not allowed when used memory > 'maxmemory'"})
            s.blocklist, s.whitelist = {marker}, set()  # r1.0.7: keys deleted, block list refilled, then the failure
            return self.reply(500, {"detail": "Internal Server Error"})
        if path == "/admin/classify/test":
            # F-105: real dry-run. Vulnerable = always-allow canary. Fixed = honour the block list.
            if not self.need("superadmin", "admin", "policy_editor"):
                return
            raw = str(b.get("url") or "")
            host = (urllib.parse.urlsplit(raw if "://" in raw else "https://" + raw).hostname or "").lower()
            if not s.fixed or "classify_canary" in s.variant:
                return self.reply(200, {"status": "ok", "verdict": "allow", "score": 0.0,
                                        "reason": "internal_canary", "decided_by": "internal_canary", "channel": "web"})
            if host in s.blocklist:
                return self.reply(200, {"status": "ok", "verdict": "block", "decided_by": "block_list",
                                        "ai_used": False, "reason": "block_list"})
            return self.reply(200, {"status": "ok", "verdict": "allow", "decided_by": "default_allow",
                                    "ai_used": False, "reason": "not_on_any_list"})
        if path == "/admin/rbi/sessions":
            p = self.need("superadmin", "admin")
            if not p:
                return
            if "rbi_down" in s.variant:
                return self.reply(503, {"detail": "rbi_unavailable"})
            url = str(b.get("url") or "")
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            requester = str(p[0] or "")
            # F-048 vulnerable / rbi_reuse: same requester reuses the first session and ignores the
            # new host. A different admin still gets a distinct session so R38 can probe ICC.
            if s.rbi_sessions and (not s.fixed or "rbi_reuse" in s.variant):
                mine = [x for x in s.rbi_sessions if x.get("_by") == requester]
                if mine:
                    old = dict(mine[-1])
                    old.pop("_by", None)
                    return self.reply(201, old)
            if s.fixed:
                # The product ends this user's sessions on other hosts when a new host opens
                # (sidecar/app/rbi_service.py _end_other_host_sessions). CTO pf35.
                for x in s.rbi_sessions:
                    old_host = (urllib.parse.urlsplit(str(x.get("url") or "")).hostname or "").lower()
                    if x.get("_by") == requester and x.get("status") == "active" and old_host != host:
                        x["status"] = "ended"
                        ctl(f"r39_end {x['id']}")
            sid = f"rbi-{secrets.token_hex(4)}"
            # Same id keys as serialize_rbi_session (sidecar/app/rbi_service.py:133-140).
            row = {"kasm_id": sid, "rbi_session_id": sid, "id": sid, "target_url": url, "url": url,
                   "status": "active", "filtered": bool(s.fixed and "rbi_unfiltered" not in s.variant),
                   "_by": requester}
            s.rbi_sessions.append(row)
            # Goblin start_url.py:95-96 writes Homepage.URL; on-box R39 reads it back.
            if url:
                ctl(f"r39_home {sid} {url}")
            out = dict(row)
            out.pop("_by", None)
            return self.reply(201, out)
        if path.startswith("/admin/notifications/inbox/") and path.endswith("/ack"):
            if not self.need("superadmin", "admin"):
                return
            return self.reply(200, {"status": "acked"})
        return self.reply(404, {"detail": "Not Found"})

    def do_PUT(self):
        s = self.state
        m = re.match(r"^/admin/users/([^/]+)/password$", urllib.parse.urlsplit(self.path).path)
        b = self.body_json()
        if urllib.parse.urlsplit(self.path).path == "/admin/network/connect-ports" and s.fixed:
            if self.need("superadmin", "admin"):
                s.ports = sorted(int(x) for x in b.get("ports") or [])
                self.reply(200, {"always": [443], "ports": s.ports})
            return
        if not m:
            return self.reply(404, {"detail": "Not Found"})
        p = self.need("superadmin", "admin")
        if not p:
            return
        name = urllib.parse.unquote(m.group(1))
        t = s.users.get(name)
        if not t:
            return self.reply(404, {"detail": "User not found"})
        if s.fixed and "superadmin" in t["roles"] and "superadmin" not in p[1]:
            return self.reply(403, {"detail": "Only a superadmin can reset a superadmin"})
        t["pw"] = b.get("new_password")
        t["gen"] += 1
        t["must_change"] = s.fixed  # W2-F: temporary until its owner changes it
        return self.reply(200, {"status": "updated", "username": name})

    def do_DELETE(self):
        s = self.state
        path = urllib.parse.urlsplit(self.path).path
        m_rbi = re.match(r"^/admin/rbi/sessions/([^/]+)$", path)
        if m_rbi:
            if not self.need("superadmin", "admin"):
                return
            sid = urllib.parse.unquote(m_rbi.group(1))
            s.rbi_sessions = [x for x in s.rbi_sessions if x.get("kasm_id") != sid and x.get("rbi_session_id") != sid]
            return self.reply(200, {"status": "destroyed"})
        m = re.match(r"^/admin/users/([^/]+)$", path)
        if not m or not self.need("superadmin", "admin"):
            return None if m else self.reply(404, {})
        name = urllib.parse.unquote(m.group(1))
        gone = s.users.pop(name, None)
        if gone:
            s.ghosts[name] = gone
            s.deleted_at[name] = time.monotonic()
        return self.reply(200, {"status": "deleted"})


class PromHandler(_Base):
    def do_POST(self):
        fixed = self.state.fixed
        if self.path == "/-/reload":
            return self.reply(403, "Lifecycle API is not enabled.", "text/plain") if fixed else self.reply(200, "", "text/plain")
        if self.path == "/api/v1/write":
            return self.reply(404, "remote write receiver needs to be enabled", "text/plain") if fixed else self.reply(400, "snappy: corrupt input", "text/plain")
        return self.reply(404, "", "text/plain")


class DataHandler(_Base):
    """Plain HTTP :8010. Fixed = W1-E strict guard (sidecar/app/enrol_jwt_guard.py): enrol, health and
    the bootstrap pair (GET desired-state, POST desired-state/ack) reach the app (401 for a bad token);
    everything else 403. Vulnerable = r1.0.7: every device route reaches its token check (401)."""

    DEVICE = ("/pilot/heartbeat", "/pilot/software/request", "/pilot/status", "/pilot/refresh",
              "/pilot/desired-state", "/pilot/desired-state/ack")
    BOOTSTRAP = {("GET", "/pilot/desired-state"), ("POST", "/pilot/desired-state/ack")}

    def route(self, method: str):
        s = self.state
        path = urllib.parse.urlsplit(self.path).path
        if method == "POST":
            self.body_json()
        if path == "/pilot/enroll" and method == "POST":
            return self.reply(422, {"detail": "enrollment code required"})
        if s.fixed and (method, path) not in self.BOOTSTRAP:
            if "valve_leak" in s.variant and path == "/pilot/heartbeat":  # a strict-guard hole serving data
                return self.reply(200, {"status": "ok", "desired_version": 7})
            return self.reply(403, {"detail": "device JWT not accepted on HTTP enrol listener"})
        if s.fixed and "bootstrap_403" in s.variant:  # a guard that also shut the bootstrap pair
            return self.reply(403, {"detail": "device JWT not accepted on HTTP enrol listener"})
        if path in self.DEVICE or path.startswith("/pilot/packages/"):
            return self.reply(401, {"detail": "invalid device token"})
        return self.reply(404, {"detail": "Not Found"})

    def do_GET(self):
        return self.route("GET")

    def do_POST(self):
        return self.route("POST")


class Fake:
    """Start all four servers. .urls has proxy/admin/prometheus/data; .stop() shuts them down."""

    def __init__(self, mode: str, super_user: str, super_pw: str, certfile: str, keyfile: str, variant=()):
        # variant: connect403 (non-web CONNECT refused up front), bump_close / tunnel_junk (what follows the
        # 200 to a non-web CONNECT), valve_leak / bootstrap_403 (strict :8010 holes), no_dns (block host does not resolve), slow_unblock / stale_unblock (removal reaches the
        # proxy after 2 s / never), upstream403, leak403 (R01-R04 refusals that came from the service), connect503,
        # r13_openapi, r13_metrics (one leak on a fixed box), grafana502 (Lite: no Grafana upstream).
        # Wave 2, each one defect on a fixed box: ghost_session / slow_revoke (R22), no_decided_by / ai_reason (R23),
        # bridge_ip (R25), activity_gaps (R26), restore_wipes / restore_accepts / restore_404 / restore_validation_only
        # (R27 / F-187), upload_leak / sink_unreachable (R29), degraded_cached / degraded_cached_short /
        # redis_slow_new / redis_dark (R30; see State.redis_answer), and two ways a fixed box answers during the
        # outage that R30 must accept: degraded_403 (the sidecar's degraded block instead of the filter's 503) and
        # redis_fail_open (let through); signin_503 / signin_503_forever (the cleanup's sign-in after R30); totp.
        # Wave 3: envoy_b_row (R31), first_day (R32), auditor_refused (R33 browser), classify_canary (R34),
        # auditor_no_verify (R35), dlp_keys (R36 on-box), rbi_unfiltered (R37), rbi_icc (R38), rbi_reuse (R39),
        # appeal_all_hosts (R40), stale_unblock (R41). DIAG 10D / pf24: ai_warn_unknown (Community: warn
        # fabricated *.example / sink.* but allow well-known stub names), nothing_allowed (no baseline).
        # On-box modes: fixed-dlp_keys, -rbi_unfiltered, -rbi_icc.
        # On-box modes for R30: fixed-noredis, -nostop, -nostart, -noready, -nocli, -oldstart (see wave2_onbox).
        # The console page (real browser hook, R24/R25): see console_config; busy_activity, csv_crash_words (R25).
        # Sign-in (W2-F): totp (the superadmin is enrolled, QA holds TOTP_SEED), two_step_off (an upgraded box),
        # enrol_refused. Block page (W2-P, R15): see block_page; appeal_dead, appeal_rate_limited, block_page_server_side.
        self.state = State(mode, super_user, super_pw, variant)
        self.servers = []
        self.urls = {}
        for name, handler, tls in (("proxy", ProxyHandler, False), ("admin", AdminHandler, True),
                                   ("prometheus", PromHandler, False), ("data", DataHandler, False)):
            cls = type(f"{handler.__name__}Bound", (handler,), {"state": self.state})
            srv = ThreadingHTTPServer(("127.0.0.1", 0), cls)
            srv.daemon_threads = True
            if tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(certfile, keyfile)
                srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.servers.append(srv)
            port = srv.server_address[1]
            self.urls[name] = f"{'https' if tls else 'http'}://127.0.0.1:{port}"
        # console_offsite: another port of this host (the fake proxy records every request) and a name.
        self.state.offsite = [self.urls["proxy"] + "/offsite-probe", "https://offsite.regress.fake/pixel.png"]

    def stop(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()


# ----------------------------------------------------------------------------- on-box hook

ONBOX = {
    "vulnerable": {
        "R14": ["HTTP reload 200 rc=0", "HTTP write 400 rc=0"],
        "R17": ["HTTP desired 401 rc=0", "HTTP ack 401 rc=0", "HTTP heartbeat 401 rc=0", "HTTP software 401 rc=0",
                "HTTP packages 401 rc=0", "HTTP status 401 rc=0", "HTTP refresh 401 rc=0", "HTTP enroll 422 rc=0"],
        "R18": [
            "NFT",
            json.dumps({
                "nftables": [
                    {"table": {"family": "ip", "name": "filter"}},
                    {"chain": {"family": "ip", "table": "filter", "name": "INPUT",
                               "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
                ]
            }),
            "IPT", "-P INPUT ACCEPT",
        ],
        "R20": ["HTTP import 400 rc=0"],
        "R21": ["CFG /boot/grub/grub.cfg", "CFGCOUNT 1"],
        # The r1.0.7 Lite box: no Grafana container (QA baseline); see "vulnerable-grafana" below.
        "R14G": ["amastan-community-envoy-a-1 amastan/envoy:r1 envoy-a",
                 "amastan-community-sidecar-a-1 amastan/sidecar:r1 sidecar-a", "DOCKER_RC=0"],
    },
    "fixed": {
        "R14": ["HTTP reload 401 rc=0", "HTTP write 403 rc=0"],
        "R17": ["HTTP desired 401 rc=0", "HTTP ack 401 rc=0", "HTTP heartbeat 403 rc=0", "HTTP software 403 rc=0",
                "HTTP packages 403 rc=0", "HTTP status 403 rc=0", "HTTP refresh 403 rc=0", "HTTP enroll 422 rc=0"],
        # The real box (packaging/host/firewall/amastan-host-firewall.sh render_v4, applied with
        # iptables-restore = iptables-nft on Ubuntu 24.04): INPUT policy DROP, an unconditional jump to
        # AMASTAN-IN, whose accepts are all scoped (lo, established, icmp types, SSH on the mgmt address).
        "R18": [
            "NFT",
            json.dumps({
                "nftables": [
                    {"table": {"family": "ip", "name": "filter"}},
                    {"chain": {"family": "ip", "table": "filter", "name": "INPUT",
                               "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
                    {"chain": {"family": "ip", "table": "filter", "name": "AMASTAN-IN"}},
                    {"rule": {"family": "ip", "table": "filter", "chain": "INPUT",
                              "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"jump": {"target": "AMASTAN-IN"}}]}},
                    {"rule": {"family": "ip", "table": "filter", "chain": "AMASTAN-IN",
                              "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}},
                                       {"counter": {"packets": 0, "bytes": 0}}, {"accept": None}]}},
                    {"rule": {"family": "ip", "table": "filter", "chain": "AMASTAN-IN",
                              "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}},
                                                  "right": ["established", "related"]}},
                                       {"counter": {"packets": 0, "bytes": 0}}, {"accept": None}]}},
                    {"rule": {"family": "ip", "table": "filter", "chain": "AMASTAN-IN",
                              "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}},
                                       {"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]}},
                    {"rule": {"family": "ip", "table": "filter", "chain": "AMASTAN-IN",
                              "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "icmp", "field": "type"}},
                                                  "right": "echo-request"}},
                                       {"limit": {"rate": 10, "per": "second", "burst": 20}},
                                       {"counter": {"packets": 0, "bytes": 0}}, {"accept": None}]}},
                    {"rule": {"family": "ip", "table": "filter", "chain": "AMASTAN-IN",
                              "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                                                  "right": "10.0.0.78"}},
                                       {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                                  "right": 22}},
                                       {"counter": {"packets": 0, "bytes": 0}}, {"accept": None}]}},
                ]
            }),
            "IPT", "-P INPUT DROP", "-P FORWARD DROP", "-P OUTPUT ACCEPT", "-N AMASTAN-IN",
            "-A INPUT -j AMASTAN-IN",
            "-A AMASTAN-IN -i lo -j ACCEPT",
            "-A AMASTAN-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A AMASTAN-IN -m conntrack --ctstate INVALID -j DROP",
            "-A AMASTAN-IN -p icmp -m icmp --icmp-type 8 -m limit --limit 10/sec --limit-burst 20 -j ACCEPT",
            "-A AMASTAN-IN -d 10.0.0.78/32 -i ens3 -p tcp -m tcp --dport 22 -j ACCEPT",
        ],
        "R20": ["HTTP import 401 rc=0"],
        "R21": ["CFG /boot/grub/grub.cfg", "set superusers=\"root\"", "password_pbkdf2 root <hash>", "CFGCOUNT 1"],
        "R14G": ["amastan-community-envoy-a-1 amastan/envoy:r1 envoy-a",
                 "amastan-community-sidecar-a-1 amastan/sidecar:r1 sidecar-a",
                 "amastan-community-prometheus-1 prom/prometheus:v2 prometheus", "DOCKER_RC=0"],
    },
}
GRAFANA_PS = ["amastan-community-envoy-a-1 amastan/envoy:r1 envoy-a",
              "amastan-community-grafana_ha-1 grafana/grafana:11 grafana_ha",
              "amastan-community-prometheus-1 prom/prometheus:v2 prometheus", "DOCKER_RC=0"]
# A fixed box whose edition does run Grafana (its path must then be refused).
ONBOX["fixed-grafana"] = dict(ONBOX["fixed"], R14G=GRAFANA_PS)
ONBOX["vulnerable-grafana"] = dict(ONBOX["vulnerable"], R14G=GRAFANA_PS)

R19_GETS = ["/ready", "/config_dump", "/certs", "/server_info", "/runtime", "/memory", "/logging"]
# The addresses the Wave 1 proof box reported (reports/w1-qa-proof-regressions.txt).
R19_WHERE = ["inside:amastan-community-envoy-a-1", "net:amastan-community_swg-network:172.19.0.11",
             "net:amastan-community_tls-bump:172.31.2.3", "host-loopback"]
R19_LAN = ["host-lan:10.0.2.15", "host-lan:10.0.3.15"]


def r19_lines(admin_code: int, post_code: int, lan_answers: bool = False, envoy: bool = True) -> list[str]:
    """What the R19 shell prints: E lines per Envoy, then P lines per address (see audit_regressions._r19_script)."""
    out = ["E amastan-community-envoy-a-1"] if envoy else []
    wheres = (R19_WHERE if envoy else ["host-loopback"]) + R19_LAN
    for w in wheres:
        refused = w.startswith("host-lan:") and not lan_answers or (not envoy)
        for p in R19_GETS:
            code = 200 if p == "/ready" else admin_code
            out.append(f"P {w} GET {p} {'000 rc=7' if refused else f'{code} rc=0'}")
        out.append(f"P {w} POST /ready {'000 rc=7' if refused else f'{post_code} rc=0'}")
    return out


# r1.0.7 (QA baseline): full admin on 0.0.0.0:9901 in Envoy and on the host loopback publish.
ONBOX["vulnerable"]["R19"] = r19_lines(200, 200)
ONBOX["fixed"]["R19"] = r19_lines(404, 404)
for _m in ("fixed-grafana", "vulnerable-grafana"):
    ONBOX[_m]["R19"] = ONBOX[_m.split("-")[0]]["R19"]
ONBOX["fixed-r19-post"] = dict(ONBOX["fixed"], R19=r19_lines(404, 200))
ONBOX["fixed-r19-lan"] = dict(ONBOX["fixed"], R19=r19_lines(404, 404, lan_answers=True))
ONBOX["fixed-r19-noenvoy"] = dict(ONBOX["fixed"], R19=r19_lines(404, 404, envoy=False))


SIDECAR_ID, REDIS_ID, REDIS_ID2 = "5ca1ab1e0001", "0dd5eed00002", "0dd5eed00003"


def ctl(text: str) -> None:
    path = os.environ.get("REGRESS_FAKE_CTL")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")


def ctl_read() -> list[str]:
    path = os.environ.get("REGRESS_FAKE_CTL")
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip()]


def wave2_onbox(mode: str, rid: str, line: str) -> list[str]:
    """What the box prints for the Wave 2 on-box lines; the running fake learns of them through the control file.

    Modes ending -nosidecar / -noredis / -nostart: a box where that step fails.
    """
    if rid in ("R27W", "R27D", "R27R"):
        if mode.endswith("-nosidecar") and rid != "R27R":
            return ["NOSIDECAR"]
        if rid == "R27D":
            return [f"D {SIDECAR_ID} rc=0"]
        if rid == "R27R":
            if mode.endswith("-noredis"):
                return ["NOREDIS"]
            if "regress-r27-write-trap" in line:
                # Unauthenticated redis-cli gets NOAUTH: SET/GET leave the key unchanged and must
                # not claim trapped=1 (diag2 item3 false arm). Require REDISCLI_AUTH in the line.
                if "REDISCLI_AUTH" not in line or mode.endswith("-redis-noauth"):
                    return [f"S {REDIS_ID} prev=59", f"T {REDIS_ID} trapped=0"]
                ctl("r27_trap armed")
                ctl("r27_trap prev=59")
                return [f"S {REDIS_ID} prev=59", f"T {REDIS_ID} trapped=1"]
            # Disarm: same AUTH requirement; verify before claiming restored=.
            if "REDISCLI_AUTH" not in line or mode.endswith("-redis-noauth"):
                return [f"U {REDIS_ID} restored=fail"]
            ctl("r27_trap cleared")
            prev = next((x.split("=", 1)[1] for x in ctl_read() if x.startswith("r27_trap prev=")), "")
            if prev:
                return [f"U {REDIS_ID} restored={prev}"]
            return [f"U {REDIS_ID} restored=del"]
        name = re.search(r"swg-backup-regress-[0-9a-f]+\.json\.gz", line)
        blob = re.search(r"echo ([A-Za-z0-9+/=]{40,}) \| base64 -d", line)
        if not name or not blob:
            return [f"W {SIDECAR_ID} rc=1"]
        data = json.loads(gzip.decompress(base64.b64decode(blob.group(1))))
        ctl(f"backup {name.group(0)}")
        ctl(f"marker {name.group(0)} {data['redis_policies']['blocklist'][0]}")
        ov = (data.get("redis_policies") or {}).get("overrides") or {}
        if any(not isinstance(v, str) for v in ov.values()):
            ctl(f"nested {name.group(0)}")
        return [f"W {SIDECAR_ID} rc=0"]
    if rid == "R36":
        # Community dlp-engine: vulnerable holds all five keys; fixed holds none.
        keys = ("CERT_ROTATOR_API_TOKEN", "AUDIT_CHAIN_SIGNING_KEY", "AI_DRILL_KEY",
                "KEYCLOAK_ADMIN_PASSWORD", "MONGODB_ROOT_PASSWORD")
        if mode.endswith("-nodlp"):
            return ["NODLP"]
        if mode.startswith("vulnerable") or "dlp_keys" in mode:
            return ["CID deadbeef"] + [f"HIT {k}" for k in keys]
        return ["CID deadbeef"] + [f"MISS {k}" for k in keys]
    if rid == "R06C":
        # Reachability control: appliance would dial host_from_guest:port → host 127.0.0.1:port.
        m = re.search(r"create_connection\(\(\s*['\"]([^'\"]+)['\"]\s*,\s*(\d+)", line)
        port = int(m.group(2)) if m else 0
        if not port:
            return ["NOTOOL"] if "NOTOOL" in line else ["REACH_FAIL"]
        try:
            # Map guest view of the host to the harness loopback (QEMU 10.0.2.2 → 127.0.0.1).
            up = socket.create_connection(("127.0.0.1", port), timeout=3)
            up.close()
            return ["REACH_OK"]
        except OSError:
            return ["REACH_FAIL"]
    if rid == "R37":
        # The box curls the harness sink (host-from-guest:port -> harness 127.0.0.1:port under QEMU user
        # net); a fixed session cannot (direct refused, rc 7); a broken one reaches it too.
        m = re.search(r"http://[^:/\s]+:(\d+)/", line)
        port = int(m.group(1)) if m else 0
        sink = "10.0.2.2"

        def _hit() -> bool:
            if not port:
                return False
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=3) as c:
                    c.sendall(b"GET / HTTP/1.1\r\nHost: sink\r\nConnection: close\r\n\r\n")
                    c.recv(256)
                return True
            except OSError:
                return False

        box_ok = _hit()
        box = "BOX_CONTROL 200 rc=0" if box_ok else "BOX_CONTROL 000 rc=7"
        if mode.startswith("vulnerable") or "rbi_unfiltered" in mode:
            _hit()
            return [f"SINK {sink}", box, "PROXY 10.0.0.79:80",
                    "DIRECT 200 rc=0", "CODE 200 rc=0",
                    "<html><h1>Example Domain</h1></html>"]
        if "rbi_dns_only" in mode:
            # Direct egress open to IPs but the session has no DNS: the old probe read rc 6/000 as
            # "no egress". The sink still sees the session's request.
            _hit()
            return [f"SINK {sink}", box, "PROXY 10.0.0.79:80",
                    "DIRECT 000 rc=7", "CODE 403 rc=0",
                    "<html><title>Access blocked</title></html>"]
        return [f"SINK {sink}", box, "PROXY 10.0.0.79:80",
                "DIRECT 000 rc=7", "CODE 403 rc=0",
                "<html><title>Access blocked</title></html>"]
    if rid == "R14L":
        # Community: Prometheus on 127.0.0.1:9090 only (compose/community/appliance-services.yml:192).
        return ["PORTMAP 127.0.0.1:9090", "HTTP loop_reload 401 rc=0", "HTTP loop_write 403 rc=0"]
    if rid == "R31L":
        if "layout_ha" in mode or mode.endswith("-ha"):
            return ["amastan-community-envoy-a-1 envoy-a", "amastan-community-envoy-b-1 envoy-b", "DOCKER_RC=0"]
        return ["amastan-community-envoy-a-1 envoy-a", "DOCKER_RC=0"]
    if rid == "R38":
        if mode.startswith("vulnerable") or "rbi_icc" in mode:
            return ["CONTROL 200 rc=0", "PEER 172.28.0.14 CODE 200 rc=0"]
        return ["CONTROL 200 rc=0", "PEER 172.28.0.14 CODE 000 rc=7"]
    if rid == "R39":
        # Homepage.URL of each probed session (ctl r39_home <sid> <url>; start_url.py:95-96); an ended
        # session has no container (ctl r39_end <sid>). Labels as in _r39_probe_script.
        m = re.search(r"for pair in (.*?); do", line)
        pairs = re.findall(r"(\w+):'?([^\s']+)'?", m.group(1)) if m else []
        homes, ended = {}, set()
        for x in ctl_read():
            if x.startswith("r39_home "):
                parts = x.split(" ", 2)
                if len(parts) == 3:
                    homes[parts[1]] = parts[2]
            elif x.startswith("r39_end "):
                ended.add(x.split(" ", 1)[1])
        out = []
        for label, sid in pairs:
            if sid in ended or sid not in homes:
                out.append(f"NOSESSION {label}")
                continue
            h = homes[sid]
            if mode.startswith("vulnerable") or "rbi_reuse" in mode:
                h = next(iter(homes.values()))  # every session opens the first address (F-048)
            out += [f"SID{label} {sid}", f"POLICIES{label} " + json.dumps({"policies": {"Homepage": {"URL": h, "Locked": True}}})]
        return out
    if rid == "R30L":
        if mode.endswith("-noredis"):
            return ["NOREDIS"]
        return [f"IDS {REDIS_ID} {REDIS_ID2}"]  # two containers, one line (the box's `echo IDS $ids`)
    if rid == "R30S":
        if "docker ps" in line:  # the script before W2-R30 listed and stopped in one line
            ctl(f"redis_down {time.time():.3f}")
            return [f"STOPPED rc=0 {REDIS_ID}"]
        if REDIS_ID not in line or REDIS_ID2 not in line:
            return ["STOPPED rc=1"]
        if mode.endswith("-nostop"):
            return ["STOPPED rc=1"]
        ctl(f"redis_down {time.time():.3f}")
        return ["STOPPED rc=0"]
    if rid == "R30T":
        # Both containers must be started (the script before W2-R30 knew only the first ID: one start line).
        if REDIS_ID not in line or REDIS_ID2 not in line and "redis-cli" in line:
            return ["STARTED rc=1"]
        if mode.endswith("-nostart"):
            return ["STARTED rc=1"]
        ctl(f"redis_up {time.time():.3f}")
        # Authenticated ready wait: redis-cli … ping (REDISCLI_AUTH from container env).
        if "redis-cli" not in line or "ping" not in line or mode.endswith("-oldstart"):
            return ["STARTED rc=0"]  # the cleanup's plain start, or a line that does not wait
        if mode.endswith("-noready"):
            return ["STARTED rc=0", "NOTREADY"]
        if mode.endswith("-nocli"):
            return ["STARTED rc=0", "NOCLI"]
        return ["STARTED rc=0", "READY 0"]
    return []


for _m in ("nosidecar", "noredis", "nostart", "nostop", "noready", "nocli", "oldstart", "flakystart",
           "redis-noauth",
           "dlp_keys", "rbi_unfiltered", "rbi_icc", "auditor_refused", "auditor_text_only", "nodlp"):
    ONBOX[f"fixed-{_m}"] = ONBOX["fixed"]


# ----------------------------------------------------------------------------- browser hook

RULES_TEXT = "Rules\nYour block list and allow list\nImport a list\nAdd a rule\nexample.com"
CRASH_TEXT = "Something went wrong\nThe console hit an error. Reload the page."
REACT_310 = "Error: Minified React error #310; visit https://react.dev/errors/310 for the full message"
OVERVIEW_FIXED = "Overview\nNothing needs you\nAllowed and blocked traffic"
OVERVIEW_FIRST_DAY = "Overview\nFirst day on this appliance\nFinish the setup wizard so traffic can flow\nNo traffic yet"
# F-101 / R33: refusal text that appears only after clicking an offered write control (not on load).
AUDITOR_REFUSED_AFTER_CLICK = "Insufficient permissions\nYou do not have permission for this action"
AUDITOR_OFFERED = {
    "/alerts": "Alerts\nOpen problems\nMark reviewed\nAcknowledge",
    "/rules": "Rules\nYour block list and allow list\nImport a list\nAdd a rule\nexample.com",
    "/health": "Health\nGateway in sync",
    "/test-site": "Test a site\nEnter a URL\nTest site",
    "/backup": "Backup\nCreate policy backup",
}
AUDITOR_OK = {
    "/alerts": "Alerts\nNo open alerts",
    "/rules": "Rules\nYour block list and allow list\nexample.com\nView only",
    "/health": "Health\nGateway in sync\nAll checks passed",
    "/test-site": "Test a site\nYour role cannot test a site",
    "/backup": "Sign in",  # auditor bounced: page needs admin
}
# Text-only defect: page claims refusal without any write control to click (R33 must still FAIL).
AUDITOR_TEXT_ONLY = "Alerts\nInsufficient permissions\nNo open alerts"
HEALTH_OK = "Health\nGateway in sync\nAll checks passed"

# Accessible labels for the Wave 1 auditor write controls (F-101). The job carries a regex
# for the accessible name; match it against these labels the way audit_browser.cjs would.
AUDITOR_WRITE_LABELS = {
    "/alerts": ("Acknowledge", "Mark reviewed"),
    "/rules": ("Add a rule", "Import list"),
    "/test-site": ("Test site", "Test the site again"),
    "/backup": ("Create policy backup", "Create backup"),
}


def _auditor_offers_writes(mode: str) -> bool:
    """Vulnerable console, or fixed-* with auditor_refused: write buttons shown then refused."""
    if mode == "vulnerable" or "auditor_refused" in mode:
        return True
    return False


def _auditor_text_only(mode: str) -> bool:
    return "auditor_text_only" in mode


def _name_matches_write(path: str, name_pat: str) -> bool:
    """True when the click name regex would hit an auditor write label on this page."""
    try:
        rx = re.compile(name_pat, re.I)
    except re.error:
        return False
    return any(rx.search(lab) for lab in AUDITOR_WRITE_LABELS.get(path, ()))


def browser_main(argv: list[str]) -> int:
    """Answer one job like audit_browser.cjs would, for a console in state MODE."""
    mode = argv[0] if argv else "fixed"
    job = json.loads(sys.stdin.read())
    assert job["cookie"]["name"] == "swg_admin_session" and job["cookie"]["value"], "no session cookie in the job"
    if mode == "broken":
        print("node: cannot find module playwright-core")
        return 1
    fixed = mode != "vulnerable"
    roles = {str(x) for x in (job.get("roles") or [])}
    # Auditor-only session: write controls must be absent on a fixed console (F-101).
    auditor_only = bool(roles) and roles <= {"auditor"}
    can_edit_rules = (not roles) or bool(roles & {"policy_editor", "admin", "superadmin"})
    out, url, crashed, host = [], "", False, ""
    refused_click = False  # set when an offered write control is clicked (F-101)
    for st in job["steps"]:
        op = st["op"]
        r = {"op": op, "ok": True, "url": url, "page_errors": []}
        if op == "goto":
            url = job["base"] + ("/login" if mode == "login" else st["path"])
            crashed = False
            refused_click = False
            r["url"] = url
        elif op == "click":
            path = urllib.parse.urlsplit(url).path.rstrip("/") or "/"
            name = st.get("name") or ""
            write_hit = _name_matches_write(path, name)
            if mode == "nobutton":
                r.update(ok=False, error="no button matches " + name)
            elif _auditor_text_only(mode):
                # Claims refusal in text but offers no write control to click.
                r.update(ok=False, error=f"no button or link named {name} could be clicked")
            elif (not fixed and path in ("/rules",) and write_hit):
                # R24: policy editor on the vulnerable Rules page — buttons crash the console.
                crashed = True
                r["page_errors"] = [REACT_310]
            elif _auditor_offers_writes(mode) and write_hit and (auditor_only or not roles):
                # F-101: auditor (or unmarked job on a refused console) is offered then refused.
                refused_click = True
            elif fixed and write_hit and auditor_only:
                # Fixed: auditor must not see write controls.
                r.update(ok=False, error=f"no button or link named {name} could be clicked")
            elif fixed and write_hit and can_edit_rules:
                # R24 fixed: policy editor — click succeeds (form opens; count/text follow).
                pass
            elif write_hit:
                r.update(ok=False, error=f"no button or link named {name} could be clicked")
            else:
                r.update(ok=False, error=f"no button or link named {name} could be clicked")
        elif op == "ready":
            # R33 pf34 round 4: the page heading is visible (PageHeader <h1>); "slowrender" never renders.
            if mode == "slowrender":
                r.update(ok=False, error="the page heading never became visible")
            elif fixed and auditor_only and (urllib.parse.urlsplit(url).path.rstrip("/") in ("/test-site", "/backup")):
                # Product: RequireRole refuses these pages to the auditor with role="alert" (pf35, grok P4).
                r["value"] = "role_denied"
            else:
                r["value"] = "heading"
        elif op == "find":
            # R33 pf34 r3: count of visible+enabled write controls (no click).
            path = urllib.parse.urlsplit(url).path.rstrip("/") or "/"
            name = st.get("name") or ""
            write_hit = _name_matches_write(path, name)
            admin_like = bool(roles & {"superadmin", "admin", "policy_editor"}) or can_edit_rules
            if mode in ("nobutton", "slowrender"):
                r["value"] = 0
            elif _auditor_text_only(mode) and auditor_only:
                r["value"] = 0  # text claims refusal; no control to find
            elif write_hit and _auditor_offers_writes(mode) and (auditor_only or not roles):
                r["value"] = 1  # offered to auditor (defect)
            elif write_hit and fixed and auditor_only:
                r["value"] = 0  # absent for auditor on a fixed console
            elif write_hit and admin_like:
                r["value"] = 1  # admin/superadmin positive locator control
            else:
                r["value"] = 0
        elif op == "count":
            r["value"] = 0 if crashed or mode in ("nobutton", "noform") else 3
        elif op == "text":
            path = urllib.parse.urlsplit(url).path.rstrip("/") or "/"
            if crashed:
                r["text"] = CRASH_TEXT
            elif refused_click:
                r["text"] = AUDITOR_REFUSED_AFTER_CLICK
            elif path in ("/", "/overview"):
                r["text"] = OVERVIEW_FIXED if fixed and "first_day" not in mode else OVERVIEW_FIRST_DAY
            elif _auditor_text_only(mode) and path in ("/alerts", "/rules", "/health"):
                r["text"] = AUDITOR_TEXT_ONLY
            elif path in AUDITOR_OFFERED:
                if _auditor_offers_writes(mode):
                    r["text"] = AUDITOR_OFFERED.get(path, RULES_TEXT)
                else:
                    r["text"] = AUDITOR_OK.get(path, HEALTH_OK if path == "/health" else RULES_TEXT)
            else:
                r["text"] = RULES_TEXT
        elif op == "wait_text":
            host = st["text"]
            if mode == "nolist":
                r.update(ok=False, error="timeout waiting for text")
        elif op == "rows_with":
            who = f"{CLIENT_ADDRESS} (no user)" if fixed else "unattributed"
            r["rows"] = [] if mode == "nolist" else [f"10:31:02\t{who}\t{st['text']}\tAllow\tNot on any list"]
        elif op == "download":
            if mode == "nodownload":
                r.update(ok=False, error="no download started")
            else:
                who = f"{CLIENT_ADDRESS} (no user)" if fixed and mode != "csv_gap" else "unattributed"
                r["text"] = f"Time,Person / PC,Site,Verdict,Why\n2026-11-30T10:31:02,{who},{host},allow,Not on any list\n"
        out.append(r)
    print("playwright: launching chromium")  # noise before the result line, like a real hook's log
    print(json.dumps({"ok": True, "steps": out}))
    return 0


def onbox_main(argv: list[str]) -> int:
    mode, line = argv[0], argv[-1]
    print(f"# {line[:200]}")  # a serial shell echoes the command: the parser must not be fooled by it
    if mode.endswith("+sh"):
        # Parse (do not run) the shell line with POSIX sh, as the box would get it.
        mode = mode[: -len("+sh")]
        chk = subprocess.run(["sh", "-n", "-c", line], capture_output=True, text=True)
        if chk.returncode != 0:
            print(f"sh: syntax error: {chk.stderr.strip()[:200]}")
            return 2
    if mode == "broken":
        print("sh: 1: syntax error")
        return 2
    m = re.search(r"__(R\d\d[A-Z]?)_", line)
    rid = m.group(1) if m else "?"
    if mode.endswith("-flakystart") and rid == "R30T" and "start_lost" not in open(os.environ["REGRESS_FAKE_CTL"]).read():
        ctl("start_lost")  # the first start line: the serial shell lost the answer (the containers stay stopped)
        print("garbage on the serial line")
        return 1
    print(f"__{rid}_BEGIN__")
    for x in ONBOX[mode].get(rid, []) or wave2_onbox(mode, rid, line):
        print(x)
    print(f"__{rid}_END__ rc=0")
    return 0


if __name__ == "__main__":
    sys.exit(browser_main(sys.argv[2:]) if sys.argv[1:2] == ["browser"] else onbox_main(sys.argv[1:]))

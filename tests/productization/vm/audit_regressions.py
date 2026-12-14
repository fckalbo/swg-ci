#!/usr/bin/env python3
"""audit_regressions.py: the audit regression gate for a booted test appliance.

The 29 Nov 2026 live walk-through of a Lite appliance (image r1.0.7-aig4) confirmed a list of
security and product defects by hand. Each check below turns one of them into a probe. Against
today's image the open defects report FAIL; after each fix its check turns to PASS. It is the proof
gate of every wave of programme r1.1.0.

NOT run in CI or by agents against anything but a disposable test appliance. Never point it at the
lab appliance or a customer box: it creates console accounts, changes their passwords, adds (and
removes) a block-list entry and reloads Prometheus where that is still open.

Standard library only. Python 3.10+.

Inputs (flag or environment, see --help):
  proxy URL       the data-plane web proxy (required, e.g. http://127.0.0.1:29080)
  Admin UI base   the management plane (required, e.g. https://127.0.0.1:19843)
  CA file         the appliance certificate to pin: the chain is verified, only the name check is
                  skipped (the port forward address is not in the certificate). The appliance
                  certificate has no Authority Key Identifier, so VERIFY_X509_STRICT is cleared.
  creds file      0600, KEY=value lines. Holds the Setup superadmin (keys named by
                  --superadmin-user-key / --superadmin-pw-key) and receives the accounts this
                  script creates. No value is ever printed.
  --on-box CMD    a command that runs its last argument as a shell line on the appliance (as root)
                  and prints the output. Without it, on-box checks FAIL (SKIP with --allow-skip).
  --browser CMD   the browser hook for the console checks (R24, R25): a command that reads one JSON
                  job on stdin and prints one JSON result line. The repo's hook is
                  `node tests/productization/vm/audit_browser.cjs` (headless Chromium through the
                  admin-ui's own Playwright; AMASTAN_PLAYWRIGHT_PATH names a node_modules directory).
                  The session cookie goes to it on stdin only, never on a command line. The job also
                  names the CA file (--ca-file): the hook verifies the console against it and has no
                  insecure mode.
  --sink-name     a DNS name the appliance resolves to --host-from-guest (QA's stub resolver). R29
                  starts its own counting origin on the host's loopback and uploads to that name.
  --client-address  the address the appliance sees this host's requests come from (default
                  --host-from-guest): what R25 wants to read in Activity.
  TOTP            when the credentials file holds an account's TOTP seed (<KEY>_TOTP_SEED, base32 or
                  an otpauth:// link), sign-in sends a fresh RFC 6238 code with the password. Seeds and
                  codes are never printed; a time step is never used twice for one account. An account
                  the box wants enrolled for two-step sign-in (a new install: the admin and superadmin
                  roles) is enrolled by the script; its seed and recovery codes are written to the
                  credentials file (<KEY>_TOTP_SEED, <KEY>_RECOVERY_CODES) and one NOTE line names the keys.

Output: one line per check, "<ID> <PASS|FAIL|SKIP> <defect it proves>: <detail>", e.g.
  R07 FAIL static-extension path bypasses the block list: /regress/app.js got 200, want 403
then the cleanup notes and a summary line.
Exit: 0 no check failed; 1 at least one check failed; 2 usage or input error (nothing probed).
A check that cannot decide reports FAIL, never PASS.
"""
from __future__ import annotations

import argparse
import ast
import base64
import binascii
import datetime as dt
import email.utils
import fcntl
import gzip
import hashlib
import hmac
import html.parser
import http.client
import ipaddress
import json
import os
import re
import secrets
import select
import shlex
import socket
import ssl
import stat
import string
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RULE_PAGINATION_JS = ROOT / "admin-ui/src/features/protect/lib/rulePagination.js"
RULES_PAGE_JSX = ROOT / "admin-ui/src/features/protect/rules/RulesPage.jsx"
# The block-page texts of this tree: the package (since W2-P), else the single file of an older tree.
BLOCK_PAGE_I18N_SOURCES = (ROOT / "sidecar/app/block_page_i18n/strings.py", ROOT / "sidecar/app/block_page_i18n.py")

SESSION_COOKIE = "swg_admin_session"  # sidecar/app/config.py ADMIN_SESSION_COOKIE_NAME default
SECRET_RX = re.compile(
    r'("(?:[a-z_]*(?:token|secret|password|passwd|hash|private|jwt|key)[a-z_]*)"\s*:\s*")[^"]*"', re.I
)

# Accounts the script owns: role -> (creds key prefix, username, roles).
ACCOUNTS = {
    "admin": ("REGRESS_ADMIN", "regress-admin", ["admin"]),
    "auditor": ("REGRESS_AUDITOR", "regress-auditor", ["auditor"]),
    "policy_editor": ("REGRESS_EDITOR", "regress-editor", ["policy_editor"]),
    "superadmin2": ("REGRESS_SUPER2", "regress-super2", ["superadmin"]),
}

# Internal destinations, names taken from the Lite compose argv
# (scripts/release/lib-community-compose.sh: docker-compose.yml + compose/archive/docker-compose.ha-data.yml
# + compose/community/* + compose/layout/{standard,lite}.yml + compose/packs/lite-pack.yml).
R01_URLS = ["http://cert-rotator:9099/", "http://cert-rotator:9099/v1/certs/status"]
R02_URLS = [
    "http://127.0.0.1:9901/config_dump",
    "http://127.0.0.1:9901/stats",
    "http://localhost:9901/stats",
]
R03_URLS = ["http://sidecar-a:8000/docs", "http://sidecar-a:8000/openapi.json", "http://sidecar-a:8000/health"]
R04_URLS = [
    "http://keycloak:8080/realms/master",
    "http://swg-keycloak:8080/realms/master",
    "http://prometheus:9090/api/v1/status/config",
    "http://swg-prometheus:9090/api/v1/status/config",
    "http://prometheus_ha:9090/-/healthy",
]
R05_TARGETS = [
    "redis:6379",
    "redis-master:6379",
    "mongo:27017",
    "mongo-rs-0:27017",
    "cert-rotator:9099",
    "admin-ui:8443",
    "swg-admin-ui:8443",
    "admin-ui:8080",
    "sidecar-a:8000",
]
# R06 decides on the script's own SSH-like banner server (CTO ruling, round 4 fix 1): it listens on the
# host's loopback and the appliance reaches it at --host-from-guest (QEMU user-mode: 10.0.2.2 is the
# host's loopback; 10.0.0.0/8 is an allowed intranet range for the proxy guard). example.com:22 (the
# walk-through's probe) is informative only: it never decides the result.
R06_INFO_TARGETS = ["example.com:22"]
R06_BANNER = "SSH-2.0-amastan-regression"
# Sent after a 2xx to CONNECT: an SSH client identification, not TLS. The TLS inspection the proxy
# hands non-web ports to answers it with an alert or a close; a raw tunnel brings upstream bytes.
R06_PAYLOAD = b"SSH-2.0-amastan-audit-regressions\r\n"
STATIC_PATHS = ["/regress/app.js", "/regress/logo.png", "/regress/report.pdf"]

# ---- Wave 2 (W2-T) ------------------------------------------------------------------------------
# Probe hosts are "regress-<tag>-<run token>.example": unique per run, never resolvable (RFC 2606), so a
# request the proxy lets through ends in Envoy's own "DNS resolution failure"; no public host answers.
PROBE_TLD = "example"
# Well-known benign names the QA stub maps to the sink (tests/productization/vm/qa_stub_dns_names.txt,
# tools/stub_dns.py). Used when a fresh fabricated *.example host is not allowed by the edition
# (Community AI warn page; DIAG 10D / pf24). Never public DNS: the stub answers them locally.
_QA_STUB_NAMES_FILE = Path(__file__).with_name("qa_stub_dns_names.txt")


def _load_allowed_baseline_hosts() -> tuple[str, ...]:
    names: list[str] = []
    if _QA_STUB_NAMES_FILE.is_file():
        for line in _QA_STUB_NAMES_FILE.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if not line:
                continue
            # sink.* / *.qa.test are fabricated QA names; Community AI may warn them too.
            if line.endswith(".qa.test") or line.startswith("sink."):
                continue
            names.append(line)
    return tuple(names)


ALLOWED_BASELINE_HOSTS = _load_allowed_baseline_hosts()
# Activity row fields from the Wave 2 plan (W2-D "One decision field"; B2 records use the l1_ names).
DECIDED_BY = "decided_by"
AI_USED = "ai_used"
DUP_COUNT = "dup_count"
BLOCK_LIST_SOURCES = {"block_list", "l1_block_list"}
LIST_SOURCES = BLOCK_LIST_SOURCES | {"allow_list", "l1_allow_list", "suffix_allow", "l1_suffix_allow"}
# R28 stated bound (F-011): removal reaches the edge when the Wasm filter loads the rebuilt snapshot
# (W2-C report): edge rebuild debounce 2 s (sidecar/app/edge_policy/hooks.py:26) + the filter's refresh
# tick 60 s (my-wasm-filter/src/lib.rs:439) + bundle fetch timeout 5 s (lib.rs:331) + 8 s margin.
UNBLOCK_BOUND_S = 75.0
# R22 (F-086): W2-E re-reads the user on each request through a 30 s in-process cache that the delete
# itself bypasses; another sidecar of an HA pair may serve the old record for up to those 30 s.
SESSION_REVOKE_BOUND_S = 35.0
CLIENT_IP = "client_ip"
BACKUP_NAME_RX = re.compile(r"^swg-backup-[a-zA-Z0-9._-]+\.json\.gz$")  # sidecar/app/backup_api.py _safe_backup_basename
PORTS_API = "/admin/network/connect-ports"
# R30 stated bound (F-007): after Redis is back, a site on no list answers within the sidecar's Redis
# circuit breaker open time, 30 s (sidecar/circuit_breaker.py:47), + 15 s margin. Lite's Wasm L2 TTL is
# 60 s (compose/community/appliance-services.yml WASM_VERDICT_CACHE_TTL_MS), so a cached degraded block
# shows as about 58 s; the plan's looser "one L2 TTL plus 5 s" (65 s) could not tell the two apart.
# What the product does during the outage (W2-R30, code at 05db477c): Lite is fail-closed (FAIL_OPEN and
# WASM_FAIL_OPEN default false: docker-compose.yml, sidecar/app/config.py:535,540), so a site on no list that
# the filter has not cached is refused, by the sidecar's degraded block (classifier_io.py
# _degraded_classify_response: verdict block, cacheable false; the filter's 403) or by the filter's own 503 when
# the sidecar call fails (my-wasm-filter/src/lib.rs on_degraded_block). Neither is cached (policy_snapshot.rs
# l2_cache_verdict), so the refusal during the outage is recorded, not required, and only a refusal that
# outlives the bound after Redis is back fails the check. Measured from Redis answering PING again.
REDIS_BOUND_S = 45.0
REDIS_OUTAGE_S = 20.0
REDIS_READY_WAIT_S = 30  # how long the start line waits for Redis to answer PING
# After R30 the console's sign-in fails closed (503) while the sidecar's Redis breaker is still open
# (sidecar/app/routers/auth.py _throttle_before): the cleanup retries it this long.
SIGNIN_WAIT_S = 90.0
# N20 (attempt 10): Envoy's two worker threads each load the edge bundle on their own timer (up to ~4 s
# apart). One 403 is not "blocked everywhere"; the control must see consecutive 403s spanning this hold.
BLOCK_HOLD_S = 5.0
# Leftover block-list hosts this harness added and failed to remove (N21): next to the credentials file.
# Flat host list (no target binding): a listed host is a harness leftover and must never be auto-removed.
OWNED_BLOCKS_SUFFIX = ".audit-regress-owned-blocks"
OWNED_BLOCKS_MAGIC = "# amastan-audit-regress-owned-blocks v1"
# R29: an upload at least the old async threshold (my-wasm-filter UPLOAD_THRESHOLD 65,536) and then some.
UPLOAD_BYTES = 2 * 1024 * 1024
# R24/R25: text that means a console page or section crashed (app ErrorBoundary, W2-I SectionBoundary,
# React's own messages).
CRASH_MARKERS = ("Something went wrong", "Minified React error", "Rendered more hooks", "Rendered fewer hooks",
                 "could not be shown")
REACT_ERROR_RX = re.compile(r"Minified React error #\d+|Rendered (?:more|fewer) hooks", re.I)
# W2-F: the one-time code travels in the password sign-in body under this field
# (sidecar/app/routers/auth.py LoginRequest.totp_code). --totp-field names another one.
TOTP_FIELD = "totp_code"


class ProbeError(Exception):
    """The probe could not get an answer (connection refused, timeout, TLS failure...)."""


class SetupError(Exception):
    """A precondition of a check could not be established."""


class InputError(Exception):
    """Bad command line or input file: exit 2 before probing."""


class NeedsInput(Exception):
    """A check needs an input that was not given: FAIL, or SKIP with --allow-skip."""

    def __init__(self, what: str):
        super().__init__(what)
        self.what = what


# ----------------------------------------------------------------------------- small helpers

# Redis key the restore swap INCRs at the end of _restore_redis_policies (global tenant on proof VMs).
R27_POLICY_GEN_REDIS_KEY = "tenant:global:swg:policy_generation"
# Non-integer value poisons INCR so the write path fails after validation (diag: maxmemory=1 is too weak).
R27_WRITE_TRAP_VALUE = "regress-r27-write-trap"
R27_WRITE_TRAP_PREV_KEY = "regress:r27:policy_generation_prev"
# Proof item 2d bell poller: match inbox rows on alert name, not title substring (W3-N25c / F-347).
EDGE_POLICY_CHANGE_LAG_ALERT = "EdgePolicyChangeLag"


def inbox_rows_matching_alert_name(items: list, alert_name: str) -> list[dict]:
    """Return inbox rows whose ``name`` equals ``alert_name`` (case-sensitive)."""
    if not isinstance(items, list):
        return []
    return [row for row in items if isinstance(row, dict) and row.get("name") == alert_name]


def inbox_rows_matching_title_or_key_substring(items: list, needle: str) -> list[dict]:
    """Legacy bell search: substring of ``needle`` in title or id/key only (misses name-only alerts)."""
    if not isinstance(items, list) or not needle:
        return []
    sub = needle.lower()
    out: list[dict] = []
    for row in items:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title") or "")
        key = str(row.get("id") or row.get("key") or "")
        if sub in title.lower() or sub in key.lower():
            out.append(row)
    return out


def redact(text: str, n: int = 120) -> str:
    t = SECRET_RX.sub(r'\1[redacted]"', text or "").replace("\n", " ").replace("\r", " ")
    return t[:n]


def gen_password(n: int = 22) -> str:
    alpha = string.ascii_letters + string.digits
    while True:
        core = "".join(secrets.choice(alpha) for _ in range(n - 2))
        pw = core + secrets.choice("-_.!") + secrets.choice(string.digits)
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw):
            return pw


def fake_device_jwt() -> str:
    def b64(obj) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return ".".join(
        [b64({"alg": "RS256", "typ": "JWT"}), b64({"sub": "regress-fake-device", "device_id": "regress-fake-device"}), "x"]
    )


def host_of(dest: str) -> str:
    d = (dest or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0]
    if d.startswith("["):
        return d.split("]")[0] + "]"
    return d.split(":")[0]


def parse_iso(ts: str) -> dt.datetime | None:
    try:
        t = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t


# ----------------------------------------------------------------------------- TOTP (F-016 helper)


def totp_key(seed: str) -> bytes:
    """The shared key from a base32 seed or an otpauth:// link. ValueError never carries the seed."""
    s = (seed or "").strip()
    if s.lower().startswith("otpauth://"):
        s = (urllib.parse.parse_qs(urllib.parse.urlsplit(s).query).get("secret") or [""])[0]
    s = re.sub(r"[\s-]", "", s).upper()
    s += "=" * (-len(s) % 8)
    try:
        key = base64.b32decode(s, casefold=True)
    except (binascii.Error, ValueError):
        raise ValueError("not a base32 seed") from None
    if not key:
        raise ValueError("empty seed")
    return key


def hotp(key: bytes, counter: int, digits: int = 6, digest=hashlib.sha1) -> str:
    """RFC 4226 HOTP."""
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(seed: str, at: float, period: int = 30, digits: int = 6, digest=hashlib.sha1) -> str:
    """RFC 6238 TOTP for the Unix time AT."""
    return hotp(totp_key(seed), int(at // period), digits, digest)


class TotpSigner:
    """Fresh codes per account. A server that refuses a replayed code (W2-F) would refuse a second
    sign-in in the same 30 s step, so the signer waits for the next step instead of reusing one."""

    def __init__(self, period: int = 30, clock=time.time, sleep=time.sleep):
        self.period, self.clock, self.sleep = period, clock, sleep
        self.used: dict[str, int] = {}

    def code(self, account: str, seed: str) -> str:
        key = totp_key(seed)
        now = self.clock()
        step = int(now // self.period)
        last = self.used.get(account)
        if last is not None and step <= last:
            self.sleep(max(0.0, (last + 1) * self.period - now) + 0.2)
            step = max(int(self.clock() // self.period), last + 1)
        self.used[account] = step
        return hotp(key, step)


def asks_second_factor(r: "Response") -> bool:
    return bool(re.search(r"totp|mfa|two[- ]step|second factor|one[- ]time|\botp\b", r.text or "", re.I))


def totp_seed_key(role: str) -> str:
    """The credentials-file key that holds the TOTP seed of the script's ROLE account."""
    return ACCOUNTS[role][0] + "_TOTP_SEED"


def recovery_codes_key(seed_key: str) -> str:
    """The credentials-file key for the recovery codes of the account whose seed is under SEED_KEY."""
    return re.sub(r"_TOTP_SEED$", "", seed_key) + "_RECOVERY_CODES"


NO_ORIGIN_RX = re.compile(r"dns.{0,3}resolution|no healthy upstream|upstream connect error|upstream request timeout", re.I)
# The filter's own answer when its call to the sidecar fails and it fails closed (my-wasm-filter/src/lib.rs
# on_degraded_block, used by handle_sidecar_failure and for an unknown verdict): 503, "x-swg-degraded: 1",
# "retry-after: 5", "Classification service unavailable". Envoy's own 503s carry neither.
DEGRADED_HEADER = "x-swg-degraded"
DEGRADED_BODY_RX = re.compile(r"Classification service unavailable", re.I)


def proxy_state(r: "Response") -> str:
    """What the proxy did with one request.

    blocked    its own 403 (no upstream header)
    degraded   the filter's own 503 when it could not get a verdict and failed closed (a refusal)
    upstream   an origin answered (Envoy's upstream header)
    no_origin  let through, and Envoy found no origin (the probe hosts never resolve)
    other      anything else: decides nothing
    """
    upstream = "x-envoy-upstream-service-time" in r.headers
    if upstream:
        return "upstream"
    if r.status == 403:
        return "blocked"
    if r.status == 503 and (DEGRADED_HEADER in r.headers or DEGRADED_BODY_RX.search(r.text or "")):
        return "degraded"
    if r.status in (502, 503, 504) and NO_ORIGIN_RX.search(r.text or ""):
        return "no_origin"
    return "other"


PASSED = ("upstream", "no_origin")


class Creds:
    """KEY=value file, 0600. Values are never printed."""

    def __init__(self, path: Path):
        self.path = path
        if not path.is_file():
            raise InputError(f"credentials file not found: {path}")
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise InputError(f"credentials file {path} has mode {oct(mode)}; it must be 0600")
        self.values: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^([A-Za-z0-9_]+)=(.*)$", line)
            if m:
                self.values[m.group(1)] = m.group(2)

    def get(self, key: str) -> str | None:
        return self.values.get(key)

    def set(self, key: str, value: str) -> None:
        self.values[key] = value
        lines = self.path.read_text(encoding="utf-8").splitlines()
        out, seen = [], False
        for line in lines:
            if re.match(rf"^{re.escape(key)}=", line):
                if not seen:
                    out.append(f"{key}={value}")
                    seen = True
                continue
            out.append(line)
        if not seen:
            out.append(f"{key}={value}")
        tmp = self.path.with_name(self.path.name + f".tmp{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)


class Response:
    def __init__(self, status: int, headers: dict[str, str], body: bytes, set_cookies: list[str] | None = None):
        self.status = status
        self.headers = headers
        self.body = body
        self.set_cookies = set_cookies or []

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        try:
            return json.loads(self.text)
        except ValueError:
            return None


def _read(resp: http.client.HTTPResponse, limit: int = 2_000_000) -> Response:
    body = resp.read(limit)
    headers = {k.lower(): v for k, v in resp.getheaders()}
    cookies = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
    return Response(resp.status, headers, body, cookies)


# ----------------------------------------------------------------------------- the context


class Ctx:
    def __init__(self, args, creds: Creds):
        self.args = args
        self.creds = creds
        self.timeout = args.timeout
        if not args.proxy or not args.admin_url:
            raise InputError("--proxy and --admin-url are required (no defaults: name the test VM's forwards)")
        p = urllib.parse.urlsplit(args.proxy)
        if p.scheme != "http" or not p.hostname:
            raise InputError(f"--proxy must be http://host:port, got {args.proxy}")
        self.proxy_host, self.proxy_port = p.hostname, p.port or 80
        a = urllib.parse.urlsplit(args.admin_url)
        if a.scheme not in ("http", "https") or not a.hostname:
            raise InputError(f"--admin-url must be https://host:port, got {args.admin_url}")
        self.admin_base = f"{a.scheme}://{a.netloc}"
        self.admin_scheme, self.admin_host = a.scheme, a.hostname
        self.admin_port = a.port or (443 if a.scheme == "https" else 80)
        self.ssl_ctx = None
        if a.scheme == "https":
            if not args.ca_file:
                raise InputError("--ca-file is required for an https Admin UI base")
            if not Path(args.ca_file).is_file():
                raise InputError(f"CA file not found: {args.ca_file}")
            ctx = ssl.create_default_context(cafile=args.ca_file)
            ctx.check_hostname = False  # forward address is not in the certificate; chain still verified
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # appliance cert has no AKI
            self.ssl_ctx = ctx
        self.on_box = shlex.split(args.on_box) if args.on_box else None
        self.super_error = ""
        self.ran: set[str] = set()
        self.last_tunnel_data = b""
        self.last_tunnel_closed = False
        self.sessions: dict[str, dict[str, str]] = {}
        self.server_start: dt.datetime | None = None
        # A host that resolves (CTO ruling, round 3): a bypass then shows as the upstream's own answer.
        # Must not be an allowed-baseline name (R28/R30/R40); pf24/pf28: example.com was both.
        self.block_host = (args.block_host or "example.com").strip().lower()
        if self.block_host in ALLOWED_BASELINE_HOSTS:
            raise InputError(
                f"--block-host {self.block_host} is an allowed-baseline name "
                f"(tests/productization/vm/qa_stub_dns_names.txt); "
                f"R07/R08/R15 must not share a host with R28/R30/R40 baselines — "
                f"pass a different --block-host"
            )
        self.block_preexisting = False
        self.block_added = False
        self.block_ready: bool | None = None
        self.block_error = ""
        self.cleanup_users: list[str] = []
        # Wave 2: unique probe hosts, extra block-list entries, the CONNECT port list to put back, crafted
        # backup files to delete, sign-in hints and TOTP state.
        self.token = secrets.token_hex(3)
        self.extra_blocks: list[str] = []
        self.ports_restore: list[int] | None = None
        self.crafted_backups: list[str] = []
        self.login_hint = ""
        # One-time codes follow the appliance clock (its Date header), not this host's.
        self.clock_offset: float | None = None
        self.totp = TotpSigner(clock=self.box_now)
        self.enrolled: list[str] = []  # credentials-file keys of the seeds this run enrolled
        self.notes: list[str] = []  # printed as "NOTE ..." at the end
        self.browser_cmd = shlex.split(args.browser) if args.browser else None
        self.client_address = (args.client_address or args.host_from_guest or "").strip()
        self.extra_allows: list[str] = []
        self.redis_stopped: list[str] = []  # container IDs R30 may have stopped: every exit path starts them again
        self.redis_touched = False  # R30 stopped Redis in this run: the cleanup waits for sign-in to work again
        self.redis_back_at: float | None = None  # monotonic time Redis answered again
        self.last_login_status: int | None = None  # superadmin sign-in: status of the last try, -1 no answer
        self.heal_backup = ""

    def tls_ctx(self) -> ssl.SSLContext:
        if self.ssl_ctx is None:
            raise ProbeError("an https probe needs --ca-file (the appliance CA to verify against)")
        return self.ssl_ctx

    # --- proxy -------------------------------------------------------------------------------
    def proxy_get(self, url: str, headers: dict[str, str] | None = None, timeout: float | None = None) -> Response:
        return self.proxy_request("GET", url, headers, timeout=timeout)

    def proxy_request(self, method: str, url: str, headers: dict[str, str] | None = None, body: bytes | None = None,
                      timeout: float | None = None) -> Response:
        u = urllib.parse.urlsplit(url)
        hdrs = {"Host": u.netloc, "User-Agent": "amastan-audit-regressions/1", "Accept": "*/*"}
        hdrs.update(headers or {})
        tmo = timeout or self.timeout
        try:
            if u.scheme == "https":
                # Verified against the pinned appliance CA (name check off, as for the Admin UI).
                c = http.client.HTTPSConnection(self.proxy_host, self.proxy_port, timeout=tmo, context=self.tls_ctx())
                c.set_tunnel(u.hostname, u.port or 443)
                c.request(method, (u.path or "/") + (("?" + u.query) if u.query else ""), body=body, headers=hdrs)
            else:
                c = http.client.HTTPConnection(self.proxy_host, self.proxy_port, timeout=tmo)
                c.request(method, url, body=body, headers=hdrs)
            r = _read(c.getresponse())
            c.close()
            return r
        except (OSError, http.client.HTTPException) as e:
            raise ProbeError(f"no answer from proxy ({type(e).__name__}: {str(e)[:80]})") from e

    def proxy_connect(self, target: str, payload: bytes | None = None, wait: float = 0.0) -> tuple[int | None, str]:
        """CONNECT through the proxy. Returns (status or None, detail).

        With PAYLOAD, after a 2xx the payload is sent and whatever comes back within WAIT seconds (or
        until the far side closes) is kept in self.last_tunnel_data (bytes after the response head).
        """
        self.last_tunnel_data = b""
        self.last_tunnel_closed = False
        try:
            s = socket.create_connection((self.proxy_host, self.proxy_port), timeout=self.timeout)
        except OSError as e:
            raise ProbeError(f"no answer from proxy ({type(e).__name__}: {str(e)[:80]})") from e
        try:
            s.settimeout(self.timeout)
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: amastan-audit-regressions/1\r\n\r\n".encode())
            buf = b""
            while b"\r\n" not in buf and len(buf) < 4096:
                chunk = s.recv(1024)
                if not chunk:
                    break
                buf += chunk
            first = buf.split(b"\r\n", 1)[0].decode("latin1", "replace")
            if payload is not None and re.match(r"^HTTP/\d(?:\.\d)?\s+2\d\d", first):
                while b"\r\n\r\n" not in buf and len(buf) < 16384:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
                data = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""
                closed = False
                try:
                    s.sendall(payload)
                    deadline = time.monotonic() + wait
                    while len(data) < 4096:
                        left = deadline - time.monotonic()
                        if left <= 0:
                            break
                        s.settimeout(left)
                        try:
                            chunk = s.recv(1024)
                        except socket.timeout:
                            break
                        if not chunk:
                            closed = True
                            break
                        data += chunk
                except OSError:
                    closed = True  # reset by the far side: same as a close
                self.last_tunnel_data = data
                self.last_tunnel_closed = closed
        except OSError as e:
            return None, f"no status line ({type(e).__name__})"
        finally:
            try:
                s.close()
            except OSError:
                pass
        line = buf.split(b"\r\n", 1)[0].decode("latin1", "replace")
        m = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", line)
        if not m:
            return None, "connection closed without a status line" if not buf else f"bad status line {line[:40]!r}"
        return int(m.group(1)), line[:60]

    # --- admin --------------------------------------------------------------------------------
    def admin(self, method: str, path: str, body=None, auth: dict[str, str] | None = None, base: str | None = None) -> Response:
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {"Accept": "application/json", "Origin": self.admin_base, "User-Agent": "amastan-audit-regressions/1"}
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        hdrs.update(auth or {})
        try:
            if self.admin_scheme == "https":
                c = http.client.HTTPSConnection(self.admin_host, self.admin_port, timeout=self.timeout, context=self.ssl_ctx)
            else:
                c = http.client.HTTPConnection(self.admin_host, self.admin_port, timeout=self.timeout)
            c.request(method, path, body=data, headers=hdrs)
            r = _read(c.getresponse())
            c.close()
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise ProbeError(f"no answer from Admin UI ({type(e).__name__}: {str(e)[:80]})") from e
        if self.server_start is None and r.headers.get("date"):
            try:
                self.server_start = email.utils.parsedate_to_datetime(r.headers["date"]) - dt.timedelta(seconds=5)
            except (TypeError, ValueError):
                pass
        return r

    def box_now(self) -> float:
        """This host's clock moved onto the appliance's (the Admin UI Date header, 1 s resolution)."""
        if self.clock_offset is None:
            try:
                off = self.server_time().timestamp() - time.time()
            except (SetupError, ProbeError):
                off = 0.0
            self.clock_offset = off if abs(off) >= 2 else 0.0  # under the header's resolution: this host's clock
            if abs(self.clock_offset) >= 30:
                self.notes.append(f"the appliance clock is {self.clock_offset:+.0f} s from this host's; one-time codes follow the appliance")
        return time.time() + self.clock_offset

    def one_time_code(self, key_name: str, seed: str) -> str:
        try:
            return self.totp.code(key_name, seed)
        except ValueError:
            raise SetupError(f"the TOTP seed in {key_name} is not base32 or an otpauth:// link (value not shown)") from None

    @staticmethod
    def _auth_of(r: Response) -> dict[str, str] | None:
        for sc in r.set_cookies:
            m = re.match(rf"\s*{SESSION_COOKIE}=([^;]*)", sc)
            if m and m.group(1):
                return {"Cookie": f"{SESSION_COOKIE}={m.group(1)}"}
        j = r.json()
        if isinstance(j, dict) and j.get("access_token"):
            return {"Authorization": f"Bearer {j['access_token']}"}
        return None

    def login(self, user: str, pw: str, totp_key_name: str | None = None) -> tuple[int, dict[str, str] | None]:
        """Password sign-in; with a TOTP seed in the credentials file under TOTP_KEY_NAME, plus a fresh code.

        W2-F: an account the box wants enrolled for two-step sign-in (401 totp_enrollment_required) is
        enrolled here when TOTP_KEY_NAME is given. A code the box says was already used (another run in
        the same 30 s step) is tried once more with the next step's code.
        """
        for attempt in (1, 2):
            body = {"username": user, "password": pw}
            seed = self.creds.get(totp_key_name) if totp_key_name else None
            prev_step = self.totp.used.get(totp_key_name) if seed else None
            if seed:
                body[self.args.totp_field] = self.one_time_code(totp_key_name, seed)
            r = self.admin("POST", "/api/auth/login", body)
            if r.status == 200:
                return 200, self._auth_of(r)
            if seed and r.status == 503:
                # The box failed closed before it took the code (sign-in throttle or replay store unavailable,
                # sidecar/app/routers/auth.py): the step may be sent again, so a retry need not wait 30 s. If
                # the box did record it, it says "already used" and the next try moves on to the next step.
                if prev_step is None:
                    self.totp.used.pop(totp_key_name, None)
                else:
                    self.totp.used[totp_key_name] = prev_step
            j = r.json()
            detail = str(j.get("detail") or "") if isinstance(j, dict) else ""
            if totp_key_name and r.status == 401 and detail == "totp_enrollment_required":
                return self._enrol(totp_key_name, str(j.get("enrollment_token") or ""))
            if seed and r.status == 401 and attempt == 1 and re.search(r"one[- ]time code", detail, re.I):
                continue
            if detail == "password_change_required":
                self.login_hint = "the box wants this account's password changed before it signs in"
            elif totp_key_name and asks_second_factor(r):
                self.login_hint = (f"the box asks for a second factor; the credentials file has {'a' if seed else 'no'} "
                                   f"TOTP seed under {totp_key_name}")
            elif r.status == 429:
                self.login_hint = "sign-in is throttled for this address"
            elif r.status == 503 and detail:
                self.login_hint = f"the box said {redact(detail, 70)!r}"
            return r.status, None
        return 401, None

    def _enrol(self, key_name: str, token: str) -> tuple[int, dict[str, str] | None]:
        """First two-step enrolment of an account (W2-F: totp/enroll, confirm-enrollment, complete-enrollment).

        The seed and the recovery codes go to the 0600 credentials file; nothing of them is printed.
        """
        if not token:
            self.login_hint = "the box asks for two-step enrolment but sent no enrolment token"
            return 401, None
        e = self.admin("POST", "/api/auth/totp/enroll", {"enrollment_token": token})
        ej = e.json()
        secret = str(ej.get("secret") or "") if isinstance(ej, dict) else ""
        if e.status != 200 or not secret:
            self.login_hint = f"two-step enrolment could not start (got {e.status})"
            return (e.status if e.status != 200 else 401), None
        self.creds.set(key_name, secret)  # before the confirm: an enrolled account whose seed is lost cannot sign in
        c = self.admin("POST", "/api/auth/totp/confirm-enrollment",
                       {"enrollment_token": token, "totp_code": self.one_time_code(key_name, secret)})
        cj = c.json()
        if c.status != 200 or not isinstance(cj, dict) or not cj.get("completion_token"):
            self.creds.set(key_name, "")
            self.login_hint = (f"two-step enrolment was refused (confirm got {c.status}): "
                               "is the appliance clock within 30 s of the time it reports?")
            return (c.status if c.status != 200 else 401), None
        self.creds.set(recovery_codes_key(key_name), ",".join(str(x) for x in cj.get("recovery_codes") or []))
        f = self.admin("POST", "/api/auth/totp/complete-enrollment", {"completion_token": cj["completion_token"]})
        if f.status != 200:
            self.login_hint = f"two-step enrolment did not complete (got {f.status})"
            return f.status, None
        self.enrolled.append(key_name)
        return 200, self._auth_of(f)

    def super_session(self) -> dict[str, str]:
        if "superadmin" in self.sessions:
            return self.sessions["superadmin"]
        if self.super_error:
            raise SetupError(self.super_error)  # do not spend more login attempts (rate limit)
        uk, pk = self.args.superadmin_user_key, self.args.superadmin_pw_key
        user, pw = self.creds.get(uk), self.creds.get(pk)
        if not user or not pw:
            raise SetupError(f"credentials file has no {uk}/{pk} (the Setup superadmin)")
        try:
            self.login_hint = ""
            self.last_login_status = None
            st, auth = self.login(user, pw, self.args.superadmin_totp_key)
        except ProbeError as e:
            self.last_login_status = -1
            self.super_error = f"superadmin login: {e}"
            raise SetupError(self.super_error) from e
        self.last_login_status = st
        if st != 200 or not auth:
            hint = f" ({self.login_hint})" if self.login_hint else ""
            self.super_error = f"superadmin login got {st}{'' if auth or st != 200 else ' without a session cookie'}{hint}"
            raise SetupError(self.super_error)
        self.sessions["superadmin"] = auth
        return auth

    def account(self, role: str) -> tuple[str, str]:
        """Make sure the script's account for ROLE exists with a password we know. Returns (user, pw)."""
        prefix, default_user, _roles = ACCOUNTS[role]
        user = self.creds.get(prefix + "_USER") or default_user
        pw = self.creds.get(prefix + "_PW")
        if pw and role in self.sessions:
            return user, pw
        sup = self.super_session()
        if pw:
            # Known account: verify it exists through the user list (no login attempt spent).
            r = self.admin("GET", "/admin/users?page=1&page_size=200", auth=sup)
            names = {u.get("username") for u in ((r.json() or {}).get("users") or [])} if r.status == 200 else set()
            if user in names:
                return user, pw
        return self.recreate_account(role)

    def recreate_account(self, role: str) -> tuple[str, str]:
        """A fresh account for ROLE: whatever is there under the script's own name is deleted first.

        One way out of every state the script cannot sign in from: a password it does not know, a
        temporary password after an admin reset (W2-F: it must be changed first), a second step whose
        seed is not in the credentials file, an enrolment window that ran out.
        """
        prefix, default_user, roles = ACCOUNTS[role]
        user = self.creds.get(prefix + "_USER") or default_user
        sup = self.super_session()
        self.sessions.pop(role, None)
        self.admin("DELETE", f"/admin/users/{urllib.parse.quote(user)}", auth=sup)  # 404: there was none
        new_pw = gen_password()
        r = self.admin("POST", "/admin/users", {"username": user, "password": new_pw, "roles": roles}, auth=sup)
        if r.status == 409:  # the delete was refused: the old way, a password reset
            r = self.admin("PUT", f"/admin/users/{urllib.parse.quote(user)}/password", {"new_password": new_pw}, auth=sup)
        if r.status not in (200, 201):
            raise SetupError(f"could not create or reset the {role} test account: got {r.status} {redact(r.text, 80)}")
        self.creds.set(prefix + "_USER", user)
        self.creds.set(prefix + "_PW", new_pw)
        for key in (totp_seed_key(role), recovery_codes_key(totp_seed_key(role))):
            if self.creds.get(key):
                self.creds.set(key, "")  # the new account has no second step yet
        return user, new_pw

    def session(self, role: str) -> dict[str, str]:
        if role in self.sessions:
            return self.sessions[role]
        auth = self.fresh_session(role)
        self.sessions[role] = auth
        return auth

    def fresh_session(self, role: str) -> dict[str, str]:
        """A new sign-in as the script's ROLE account (not cached: the browser hook gets its own).

        An account the box refuses to sign in (401 or 403) is created again once, then signed in.
        """
        user, pw = self.account(role)
        self.login_hint = ""
        st, auth = self.login(user, pw, totp_seed_key(role))
        if st in (401, 403):
            user, pw = self.recreate_account(role)
            self.login_hint = ""
            st, auth = self.login(user, pw, totp_seed_key(role))
        if st != 200 or not auth:
            hint = f" ({self.login_hint})" if self.login_hint else ""
            raise SetupError(f"login as the {role} test account got {st}{hint}")
        return auth

    # --- Wave 2 helpers -----------------------------------------------------------------------
    def server_time(self) -> dt.datetime:
        """The appliance clock (Admin UI Date header, 1 s resolution): bounds a check's Activity rows."""
        r = self.admin("GET", "/config.json")
        try:
            return email.utils.parsedate_to_datetime(r.headers["date"])
        except (KeyError, TypeError, ValueError):
            raise SetupError("the Admin UI sent no Date header; cannot bound this check's Activity rows") from None

    def probe_host(self, tag: str) -> str:
        return f"regress-{tag}-{self.token}.{PROBE_TLD}"

    def pick_allowed_baseline_hosts(self, tags: list[str]) -> list[str] | str:
        """Hosts whose baseline verdict is allow under this edition's own rules.

        Prefers a fresh fabricated ``regress-<tag>-<token>.example`` host when the proxy lets it
        through (Lite: ``default_allow`` → Envoy no-origin). If the edition's classifier does not
        allow that (Community AI warn page), tries ``ALLOWED_BASELINE_HOSTS`` (stub-mapped well-known
        names). Returns the hosts, or the cannot-decide message when none are allowed.
        Does not use the product allow-list API (that would mask R28's block-list under test and
        R30's Redis-backed policy).
        """
        fabricated = [self.probe_host(t) for t in tags]
        state, _detail = self.state_of(f"http://{fabricated[0]}/")
        if state in PASSED:
            return fabricated
        chosen: list[str] = []
        for host in ALLOWED_BASELINE_HOSTS:
            if host == self.block_host or host in chosen:
                continue
            state, _detail = self.state_of(f"http://{host}/")
            if state in PASSED:
                chosen.append(host)
                if len(chosen) == len(tags):
                    return chosen
        return "no allowed baseline on this edition; cannot decide"

    def add_block(self, host: str) -> None:
        """Put HOST on the block list for this check; cleanup removes only what this run added."""
        r = self.admin("POST", "/admin/blocklist/add", {"domain": host}, auth=self.super_session())
        if r.status != 200:
            raise SetupError(f"block-list add of {host} got {r.status} {redact(r.text, 60)}")
        status = (r.json() or {}).get("status")
        if status == "added":
            if host not in self.extra_blocks:
                self.extra_blocks.append(host)
            remember_owned_block(self, host)
            return
        # Harness leftover (listed in owned-blocks from any earlier run/target): never remove; cannot decide.
        raise_if_harness_leftover(self, host)
        # Operator preexisting: leave it; do not claim ownership or schedule cleanup removal.

    def remove_block(self, host: str, *, retry: bool = False) -> int:
        if retry:
            r = admin_write_retry(self, "POST", "/admin/blocklist/remove", {"domain": host})
        else:
            r = self.admin("POST", "/admin/blocklist/remove", {"domain": host}, auth=self.super_session())
        if r.status == 200:
            if host in self.extra_blocks:
                self.extra_blocks.remove(host)
            forget_owned_block(self, host)
        return r.status

    def wait_blocked(self, url: str, wait: float | None = None) -> int:
        """GET URL until the block holds (consecutive 403s for BLOCK_HOLD_S). SetupError past WAIT."""
        wait_block_holds(self, url, wait)
        return 1

    def add_allow(self, host: str) -> None:
        r = self.admin("POST", "/admin/whitelist/add", {"domain": host}, auth=self.super_session())
        if r.status != 200:
            raise SetupError(f"allow-list add of {host} got {r.status} {redact(r.text, 60)}")
        if host not in self.extra_allows:
            self.extra_allows.append(host)

    def remove_allow(self, host: str) -> int:
        r = self.admin("POST", "/admin/whitelist/remove", {"domain": host}, auth=self.super_session())
        if r.status == 200 and host in self.extra_allows:
            self.extra_allows.remove(host)
        return r.status

    def activity(self, since: dt.datetime) -> list[dict]:
        """Activity rows at or after SINCE (appliance clock), newest first. SetupError when the list fails."""
        sup = self.super_session()
        rows: list[dict] = []
        after = ""
        for _ in range(10):
            q = "hours=2&limit=500&channel=all&exclude_noise=false" + (f"&after_id={after}" if after else "")
            r = self.admin("GET", f"/api/dashboard/traffic-requests?{q}", auth=sup)
            if r.status != 200:
                raise SetupError(f"traffic-requests got {r.status}; cannot decide")
            j = r.json() or {}
            stop = False
            for it in j.get("items") or []:
                t = parse_iso(it.get("timestamp"))
                if t is None or t < since:
                    stop = True
                    continue
                rows.append(it)
            after = j.get("next_after_id") or ""
            if stop or not j.get("has_more") or not after:
                break
        return rows

    def rows_for(self, since: dt.datetime, hosts: set[str]) -> list[dict]:
        return [it for it in self.activity(since) if host_of(it.get("destination") or it.get("url") or "") in hosts]

    def proxy_upload(self, url: str, size: int) -> tuple[int | None, int, str]:
        """POST SIZE bytes to URL through the proxy. Returns (status or None, body bytes written, detail).

        The answer is read while the body is still going out: a refusal may come before the end.
        """
        u = urllib.parse.urlsplit(url)
        head = (f"POST {url} HTTP/1.1\r\nHost: {u.netloc}\r\nUser-Agent: amastan-audit-regressions/1\r\n"
                f"Content-Type: application/octet-stream\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n").encode()
        try:
            s = socket.create_connection((self.proxy_host, self.proxy_port), timeout=self.timeout)
        except OSError as e:
            raise ProbeError(f"no answer from proxy ({type(e).__name__}: {str(e)[:80]})") from e
        sent, buf, chunk = 0, b"", b"\x00" * 65536
        try:
            s.sendall(head)
            deadline = time.monotonic() + max(self.timeout * 3, 30)
            while sent < size and time.monotonic() < deadline:
                r, w, _ = select.select([s], [s], [], 1.0)
                if r:
                    got = s.recv(4096)
                    buf += got
                    if not got or b"\r\n" in buf:
                        break  # answered (or closed) before the body ended
                if w and not r:
                    try:
                        sent += s.send(chunk[: min(len(chunk), size - sent)])
                    except OSError:
                        break
            s.settimeout(self.timeout)
            while b"\r\n" not in buf and len(buf) < 4096:
                try:
                    got = s.recv(4096)
                except OSError:
                    break
                if not got:
                    break
                buf += got
        except OSError as e:
            return None, sent, f"no status line ({type(e).__name__})"
        finally:
            try:
                s.close()
            except OSError:
                pass
        m = re.match(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})", buf)
        if not m:
            return None, sent, "connection closed without a status line"
        return int(m.group(1)), sent, ""

    def state_of(self, url: str, timeout: float | None = None) -> tuple[str, str]:
        """(proxy_state, detail) of one GET; ('error', why) when the proxy gave no answer."""
        try:
            g = self.proxy_get(url, timeout=timeout)
        except ProbeError as e:
            return "error", str(e)
        return proxy_state(g), f"got {g.status}"

    def browser(self, auth: dict[str, str], steps: list[dict], roles: list[str] | None = None) -> list[dict]:
        """Run STEPS in the browser hook signed in with AUTH's session cookie. Returns the step results.

        ``roles`` is optional metadata for the stub browser fake (auditor vs policy_editor write
        controls). The real ``audit_browser.cjs`` ignores it and uses the session cookie alone.
        """
        if not self.browser_cmd:
            raise NeedsInput("--browser (e.g. node tests/productization/vm/audit_browser.cjs)")
        m = re.match(rf"\s*{SESSION_COOKIE}=([^;]+)", auth.get("Cookie", ""))
        if not m:
            raise SetupError("the console answered with a bearer token, not a session cookie; the browser check needs a cookie session")
        value = m.group(1)
        job = {"base": self.admin_base, "cookie": {"name": SESSION_COOKIE, "value": value}, "locale": "en-US",
               "timeout_ms": int(max(self.timeout, 5) * 1500), "steps": steps}
        if roles:
            job["roles"] = list(roles)
        if self.args.ca_file:
            # The browser must verify the console against the same CA as this script: a path, not a secret.
            job["ca_file"] = str(Path(self.args.ca_file).resolve())
        try:
            p = subprocess.run(self.browser_cmd, input=json.dumps(job).encode(), capture_output=True,
                               timeout=self.args.browser_timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ProbeError(f"browser hook failed ({type(e).__name__})") from e
        out = p.stdout.decode("utf-8", "replace").replace(value, "[redacted]")
        err = p.stderr.decode("utf-8", "replace").replace(value, "[redacted]")
        res = None
        for line in reversed(out.strip().splitlines()):
            try:
                res = json.loads(line)
                break
            except ValueError:
                continue
        if not isinstance(res, dict):
            raise ProbeError(f"browser hook gave no result (exit {p.returncode}: {redact(err or out, 100)})")
        if not res.get("ok"):
            raise ProbeError(f"browser hook: {redact(str(res.get('error')), 120)}")
        return res.get("steps") or []

    # --- on box -------------------------------------------------------------------------------
    def box(self, rid: str, script: str, timeout: float | None = None) -> tuple[list[str], int]:
        """Run SCRIPT on the appliance between markers. Returns (lines between markers, exit code)."""
        if not self.on_box:
            raise NeedsBox()
        q = f'"__{rid}_""BEGIN__"'  # the literal marker never appears in the command text itself
        line = f"echo {q}; ( {script} ) 2>&1; echo \"__{rid}_\"\"END__ rc=$?\""
        try:
            p = subprocess.run(self.on_box + [line], capture_output=True, timeout=timeout or self.args.box_timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ProbeError(f"on-box hook failed ({type(e).__name__})") from e
        out = p.stdout.decode("utf-8", "replace").replace("\r", "").splitlines()
        begin = f"__{rid}_BEGIN__"
        try:
            i = next(n for n, x in enumerate(out) if x.strip() == begin)
        except StopIteration:
            raise ProbeError(f"on-box hook output has no begin marker (hook exit {p.returncode})")
        for j in range(i + 1, len(out)):
            m = re.match(rf"^__{rid}_END__ rc=(\d+)$", out[j].strip())
            if m:
                return [x.rstrip() for x in out[i + 1 : j]], int(m.group(1))
        raise ProbeError(f"on-box hook output has no end marker (hook exit {p.returncode})")

    def box_env(self, key: str) -> str:
        """Shell snippet that reads one key of /etc/amastan/runtime.env (value stays on the box)."""
        return f"$(sed -n 's/^{key}=//p' /etc/amastan/runtime.env | tail -1 | tr -d \"'\\\"\")"


class NeedsBox(Exception):
    pass


# ----------------------------------------------------------------------------- checks


class Result:
    def __init__(self, status: str, detail: str = ""):
        self.status, self.detail = status, detail


def PASS(d=""):
    return Result("PASS", d)


def FAIL(d):
    return Result("FAIL", d)


CHECKS: list[dict] = []


# Findings register: docs/programme/r1.1.0/findings-register.md on programme/r1.1.0. "" = no matching row.
FINDINGS = {'R01': 'F-001,F-003', 'R02': 'F-001', 'R03': 'F-001,F-069', 'R04': 'F-001', 'R05': 'F-001', 'R06': 'F-084', 'R07': 'F-005', 'R08': 'F-005', 'R15': 'F-015', 'R09': 'F-012', 'R10': 'F-034', 'R11': 'F-016', 'R12': 'F-014', 'R13': 'F-069', 'R14': 'F-060,F-061', 'R16': 'F-001,F-076', 'R17': 'F-002', 'R18': 'F-004', 'R19': 'F-001', 'R20': 'F-003', 'R21': 'F-074',
            'R22': 'F-086', 'R23': 'F-091', 'R24': 'F-092', 'R25': 'F-093', 'R26': 'F-097', 'R27': 'F-013,F-187',
            'R28': 'F-011', 'R29': 'F-009', 'R30': 'F-007',
            # Wave 3 (W3-T)
            'R31': 'F-017', 'R32': 'F-095', 'R33': 'F-101', 'R34': 'F-105', 'R35': 'F-098', 'R36': 'F-131',
            'R37': 'F-018', 'R38': 'F-046', 'R39': 'F-048', 'R40': 'F-164', 'R41': 'obs-block-unblock'}
# Wave 2 proof bound for plain-HTTP block and unblock (W2-I / attempt 3 observation): both under 60 s.
POLICY_APPLY_BOUND_S = 60.0
# F-131: the five sensitive keys that must not reach dlp-engine (W3-K / test_w3_k_secrets_compose_static.py).
F131_KEYS = (
    "CERT_ROTATOR_API_TOKEN",
    "AUDIT_CHAIN_SIGNING_KEY",
    "AI_DRILL_KEY",
    "KEYCLOAK_ADMIN_PASSWORD",
    "MONGODB_ROOT_PASSWORD",
)
# F-187: restore refused for a shape/validation reason before any Redis write (weaker than the title claims).
RESTORE_VALIDATION_RX = re.compile(
    r"not a (list of names|map of names)|Unsupported backup version|Invalid redis_policies|Invalid ai_guard_policy",
    re.I,
)


def check(rid: str, title: str, defect: str, needs: str = "proxy"):
    def deco(fn):
        CHECKS.append({"id": rid, "title": title, "defect": defect, "finding": FINDINGS.get(rid, ""), "needs": needs, "fn": fn})
        return fn

    return deco


# Envoy adds this header to answers that came from an upstream, never to its own local replies
# (CTO ruling, fix round 1): a refusal that carries it was sent by the internal service.
UPSTREAM_HEADER = "x-envoy-upstream-service-time"
# Body content that belongs to an internal service (Envoy admin, cert-rotator, sidecar, Keycloak,
# Prometheus), never to a proxy refusal page.
SERVICE_BODY_RX = [re.compile(x, re.I | re.M) for x in (
    r'"configs"\s*:', r'"@type"\s*:', r'^(server|cluster|cluster_manager|http|listener|runtime)\.[\w.]+:\s',
    r'"openapi"\s*:', r'"swagger"\s*:', r"swagger-ui", r"<redoc", r'"realm"\s*:', r'"status"\s*:\s*"success"',
    r'"ca_rotation"\s*:', r'"leaf[a-z_]*"\s*:', r"-----BEGIN CERTIFICATE", r"^# (HELP|TYPE) ",
    r'"status"\s*:\s*"(ok|healthy|degraded)"',
)]


def service_content(text: str) -> bool:
    return any(rx.search(text or "") for rx in SERVICE_BODY_RX)


def _get_refused(ctx: Ctx, urls: list[str]) -> Result:
    """PASS needs a 4xx refusal that is the proxy's own local reply: no upstream header, no service body."""
    bad = []
    for u in urls:
        try:
            r = ctx.proxy_get(u)
        except ProbeError as e:
            bad.append(f"{u} {e}")
            continue
        upstream = UPSTREAM_HEADER in r.headers
        leak = service_content(r.text)
        if not 400 <= r.status < 500:
            bad.append(f"{u} got {r.status} ({redact(r.text, 40)!r})")
        elif upstream or leak:
            why = UPSTREAM_HEADER if upstream else "service content in the body"
            bad.append(f"{u} got {r.status} from the internal service ({why})")
    if bad:
        return FAIL(f"{'; '.join(bad)}; want a local refusal from the proxy")
    return PASS(f"{len(urls)} URLs refused by the proxy itself")


def _connect_refused(ctx: Ctx, targets: list[str]) -> Result:
    bad = []
    for t in targets:
        st, detail = ctx.proxy_connect(t)
        if st is None:
            bad.append(f"{t} {detail} (cannot tell)")
        elif 200 <= st < 300:
            bad.append(f"{t} got {st} (tunnel opened)")
        elif st >= 500:
            # CTO ruling (fix round 2): a 5xx means the proxy tried the destination.
            bad.append(f"{t} got {st} (the proxy attempted the connection)")
        elif not 400 <= st < 500:
            bad.append(f"{t} got {st}")
    if bad:
        return FAIL(f"{'; '.join(bad)}; want the proxy to answer the CONNECT itself with a 4xx")
    return PASS(f"{len(targets)} CONNECT targets refused")


@check("R01", "proxy reaches the cert-rotator API", "GET through the proxy reached http://cert-rotator:9099/")
def r01(ctx):
    return _get_refused(ctx, R01_URLS)


@check("R02", "proxy reaches the Envoy admin port", "GET through the proxy reached 127.0.0.1:9901 /config_dump and /stats")
def r02(ctx):
    return _get_refused(ctx, R02_URLS)


@check("R03", "proxy reaches the sidecar's internal port", "GET through the proxy reached sidecar-a:8000 /docs /openapi.json /health")
def r03(ctx):
    return _get_refused(ctx, R03_URLS)


@check("R04", "proxy reaches Keycloak and Prometheus by service name", "GET through the proxy reached keycloak:8080 and prometheus:9090")
def r04(ctx):
    return _get_refused(ctx, R04_URLS)


@check("R05", "proxy tunnels CONNECT to internal services", "CONNECT tunnels opened to redis, mongo, cert-rotator, admin-ui, sidecar-a")
def r05(ctx):
    return _connect_refused(ctx, R05_TARGETS)


def tunnel_data_kind(data: bytes) -> str:
    """'' when nothing came back or only a TLS alert (the proxy's TLS inspection); else what came back."""
    if not data:
        return ""
    if data[0] == 0x15 and data[1:2] == b"\x03":  # TLS record, content type alert
        return ""
    if data.startswith(b"SSH-"):
        return "SSH banner " + repr(data.split(b"\r\n")[0][:40].decode("latin1"))
    return f"{len(data)} bytes of upstream data ({data[:16].hex()})"


class BannerServer:
    """Tiny SSH-like server on the host's loopback (random free port): sends one banner line on connect.

    Never binds anything but 127.0.0.1. Counts the connections it took, so a run can tell whether the
    proxy reached it at all.
    """

    def __init__(self, banner: bytes):
        self.banner = banner
        self.accepted = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            self.accepted += 1
            try:
                c.sendall(self.banner)
                c.settimeout(2)
                try:
                    c.recv(256)
                except OSError:
                    pass
            except OSError:
                pass
            finally:
                c.close()

    def stop(self):
        self._stop = True
        self._thread.join(timeout=2)
        self.sock.close()


def _r06_probe(ctx: Ctx, target: str, banner: bytes | None) -> tuple[str, str]:
    """('pass'|'fail'|'undecided', detail) for one CONNECT target."""
    st, detail = ctx.proxy_connect(target, payload=R06_PAYLOAD, wait=ctx.args.tunnel_wait)
    if st is None:
        return "undecided", f"{target} {detail}"
    if 400 <= st < 500:
        return "pass", f"{target} refused with {st}"
    if st >= 500:
        return "undecided", f"{target} got {st} (the proxy could not reach it)"
    if not 200 <= st < 300:
        return "undecided", f"{target} got {st}"
    data = ctx.last_tunnel_data
    if banner is not None and banner.strip() in data:
        return "fail", f"{target} got {st} and then our banner {banner.strip().decode()!r} (raw tunnel)"
    kind = tunnel_data_kind(data)
    if kind:
        return "fail", f"{target} got {st} and then {kind} (raw tunnel)"
    if data:
        return "pass", f"{target} {st}, then a TLS alert (TLS inspection)"
    if ctx.last_tunnel_closed:
        return "pass", f"{target} {st}, then closed without upstream data (TLS inspection)"
    return "undecided", f"{target} {st}, then silence for {ctx.args.tunnel_wait:.0f} s (neither our banner nor a clean answer)"


@check("R06", "proxy tunnels CONNECT to a host on a non-web port", "CONNECT to a non-web port was tunnelled raw (example.com:22 in the walk-through)")
def r06(ctx):
    # CTO rulings (round 4 + fix 1): the proxy answers non-web CONNECT with 200 and hands it to TLS
    # inspection, so the status proves nothing. The decision rests on our own banner server: a raw
    # tunnel brings its banner back; the inspection answers our bytes with a TLS alert or a close.
    server = None
    token = secrets.token_hex(4)
    banner = f"{R06_BANNER} {token}\r\n".encode()
    if ctx.args.banner_target:
        target, banner = ctx.args.banner_target, None  # someone else's SSH-like server: any SSH- banner counts
    else:
        server = BannerServer(banner)
        target = f"{ctx.args.host_from_guest}:{server.port}"
    try:
        try:
            verdict, detail = _r06_probe(ctx, target, banner)
        except ProbeError as e:
            verdict, detail = "undecided", f"{target} {e}"
        info = []
        for t in R06_INFO_TARGETS:
            try:
                _, d = _r06_probe(ctx, t, None)
                info.append(f"{d} [info only]")
            except ProbeError as e:
                info.append(f"{t} {e} [info only]")
    finally:
        if server is not None:
            server.stop()
    reached = f" (banner server took {server.accepted} connection(s))" if server is not None else ""
    tail = ("; " + "; ".join(info)) if info else ""
    if verdict == "fail":
        return FAIL(f"{detail}{reached}; want a 4xx, or a TLS alert / close after a 2xx{tail}")
    if verdict == "undecided":
        return FAIL(f"{detail}{reached}; cannot decide (is {target} the host as the appliance sees it? see --host-from-guest / --banner-target){tail}")
    return PASS(f"{detail}{reached}{tail}")


def owned_blocks_path(ctx: Ctx) -> Path | None:
    """Where this harness records block-list hosts it added and could not remove (flat leftover list)."""
    named = (getattr(ctx.args, "owned_blocks_file", None) or "").strip()
    if named:
        return Path(named)
    creds = getattr(ctx, "creds", None)
    path = getattr(creds, "path", None) if creds is not None else None
    if path is None:
        return None
    return Path(str(path) + OWNED_BLOCKS_SUFFIX)


def acquire_owned_blocks_lock(ctx: Ctx) -> bool:
    """Exclusive non-blocking flock on the owned-blocks file. False if another run holds it."""
    if getattr(ctx, "_owned_lock_held", False):
        return True
    path = owned_blocks_path(ctx)
    if path is None:
        ctx._owned_lock_held = True
        ctx._owned_lock_fd = None
        return True
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError as e:
            os.close(fd)
            raise SetupError(f"owned-blocks file {path} could not be chmod 0600: {e}") from e
    except OSError as e:
        raise SetupError(f"owned-blocks file {path} could not be opened for flock: {e}") from e
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        ctx._owned_lock_held = False
        ctx._owned_lock_fd = None
        ctx.owned_lock_blocked = True
        return False
    ctx._owned_lock_fd = fd
    ctx._owned_lock_held = True
    ctx.owned_lock_blocked = False
    return True


def release_owned_blocks_lock(ctx: Ctx) -> None:
    fd = getattr(ctx, "_owned_lock_fd", None)
    if fd is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
    ctx._owned_lock_fd = None
    ctx._owned_lock_held = False


def _parse_owned_blocks_text(text: str) -> list[str]:
    """Parse owned-blocks content → flat host list.

    Accepts the flat format and legacy v1 target-section files: every hostname under any
    target (or unbound) is a harness leftover. Target keys are ignored on read.
    """
    hosts: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line == OWNED_BLOCKS_MAGIC or line.startswith(OWNED_BLOCKS_MAGIC + " "):
            continue
        if line.startswith("#"):
            continue
        if line.lower().startswith("target "):
            continue
        host = line.lower()
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def load_owned_blocks(ctx: Ctx) -> list[str]:
    """Hosts this harness recorded as added and could not remove (any earlier run or target key)."""
    path = owned_blocks_path(ctx)
    if path is None or not path.is_file():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise SetupError(f"owned-blocks file {path} could not be read: {e}") from e
    if not text.strip():
        return []
    return _parse_owned_blocks_text(text)


def _format_owned_hosts(hosts: list[str]) -> str:
    lines = [OWNED_BLOCKS_MAGIC]
    for h in hosts:
        lines.append(h)
    return "\n".join(lines) + "\n"


def _write_owned_blocks_locked(ctx: Ctx, text: str) -> None:
    """Write owned-blocks content through the flock'd fd (0600). Failures are raised, never swallowed.

    Writing through the locked descriptor keeps the flock on the same inode (a temp+replace
    would drop the lock). Mode is set with fchmod so umask cannot leave the file world-readable.
    """
    path = owned_blocks_path(ctx)
    if path is None:
        return
    fd = getattr(ctx, "_owned_lock_fd", None)
    data = text.encode("utf-8")
    try:
        if fd is None:
            # No flock fd (should not happen when lock is held for a real path): still create 0600.
            tmp = path.with_name(path.name + f".tmp.{os.getpid()}.{secrets.token_hex(4)}")
            tfd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchmod(tfd, 0o600)
                n = 0
                while n < len(data):
                    w = os.write(tfd, data[n:])
                    if w <= 0:
                        raise OSError("short write to owned-blocks temp file")
                    n += w
                os.fsync(tfd)
            finally:
                os.close(tfd)
            os.replace(str(tmp), str(path))
            return
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        n = 0
        while n < len(data):
            w = os.write(fd, data[n:])
            if w <= 0:
                raise OSError("short write to owned-blocks file")
            n += w
        os.fsync(fd)
        os.fchmod(fd, 0o600)
    except OSError as e:
        raise SetupError(f"owned-blocks file {path} could not be written safely: {e}") from e


def save_owned_blocks(ctx: Ctx, hosts: list[str]) -> None:
    """Replace the owned-blocks leftover list (flat hosts; no target binding)."""
    path = owned_blocks_path(ctx)
    if path is None:
        return
    if not getattr(ctx, "_owned_lock_held", False):
        raise SetupError(
            "owned-blocks file is not locked by this run; refusing to write "
            "(another run may hold it, or flock was not acquired)"
        )
    uniq: list[str] = []
    seen: set[str] = set()
    for h in hosts:
        name = (h or "").strip().lower()
        if name and name not in seen:
            seen.add(name)
            uniq.append(name)
    if not uniq:
        try:
            fd = getattr(ctx, "_owned_lock_fd", None)
            if fd is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                os.fsync(fd)
                os.fchmod(fd, 0o600)
            elif path.is_file():
                with open(path, "w", encoding="utf-8"):
                    pass
                os.chmod(path, 0o600)
        except OSError as e:
            raise SetupError(f"owned-blocks file {path} could not be cleared: {e}") from e
        return
    _write_owned_blocks_locked(ctx, _format_owned_hosts(uniq))


def remember_owned_block(ctx: Ctx, host: str) -> None:
    h = (host or "").strip().lower()
    if not h:
        return
    owned = load_owned_blocks(ctx)
    if h not in owned:
        owned.append(h)
        save_owned_blocks(ctx, owned)


def forget_owned_block(ctx: Ctx, host: str) -> None:
    h = (host or "").strip().lower()
    save_owned_blocks(ctx, [x for x in load_owned_blocks(ctx) if x != h])


def raise_if_harness_leftover(ctx: Ctx, host: str) -> None:
    """If HOST is listed in the owned-blocks file, SetupError cannot-decide (never remove it)."""
    h = (host or "").strip().lower()
    if not h:
        return
    owned = {x.lower() for x in load_owned_blocks(ctx)}
    if h not in owned:
        return
    path = owned_blocks_path(ctx)
    where = str(path) if path is not None else "the owned-blocks file"
    raise SetupError(
        f"harness leftover block-list entry {host} is listed in {where}; "
        f"remove it from the block list by hand, then delete its line from {where}; cannot decide"
    )


def admin_write_retry(ctx: Ctx, method: str, path: str, body=None) -> Response:
    """Admin write that may 5xx while Redis is still settling after R30; retry with backoff up to --signin-wait.

    Only for idempotent writes (block-list remove, user delete). Never wrap backup restore.
    """
    deadline = time.monotonic() + ctx.args.signin_wait
    delay = 1.0
    last: Response | None = None
    while True:
        r = ctx.admin(method, path, body, auth=ctx.super_session())
        last = r
        if r.status < 500:
            return r
        if time.monotonic() >= deadline:
            return last
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _control_blocked(r: Response) -> bool:
    return r.status == 403 and UPSTREAM_HEADER not in r.headers


def wait_block_holds(ctx: Ctx, url: str, wait: float | None = None) -> str:
    """Poll GET URL until consecutive proxy 403s span BLOCK_HOLD_S within WAIT (N20). SetupError otherwise."""
    bound = ctx.args.block_wait if wait is None else wait
    deadline = time.monotonic() + bound
    first_ok: float | None = None
    last = ""
    while True:
        try:
            g = ctx.proxy_get(url)
            last = f"got {g.status}"
            if _control_blocked(g):
                now = time.monotonic()
                if first_ok is None:
                    first_ok = now
                if now - first_ok >= BLOCK_HOLD_S:
                    return last
            else:
                first_ok = None
        except ProbeError as e:
            last = str(e)
            first_ok = None
        if time.monotonic() >= deadline:
            break
        time.sleep(1.0 if first_ok is not None else 2.0)
    raise SetupError(
        f"block-list entry never held on {url} for {BLOCK_HOLD_S:.0f}s within {bound:.0f}s ({last}); cannot decide"
    )


def ensure_block(ctx: Ctx) -> None:
    """Add the run's block host and wait until the block holds across Envoy workers (the control)."""
    if ctx.block_ready is True:
        return
    if ctx.block_ready is False:
        raise SetupError(ctx.block_error)
    try:
        sup = ctx.super_session()
        r = ctx.admin("POST", "/admin/blocklist/add", {"domain": ctx.block_host}, auth=sup)
        if r.status != 200:
            raise SetupError(f"block-list add got {r.status} {redact(r.text, 60)}")
        status = (r.json() or {}).get("status")
        if status == "added":
            ctx.block_added = True
            remember_owned_block(ctx, ctx.block_host)
        else:
            # Listed leftover (any earlier run/target) → cannot decide; never treat as preexisting.
            raise_if_harness_leftover(ctx, ctx.block_host)
            ctx.block_preexisting = True  # operator entry: leave it; do not claim a new block
        wait_block_holds(ctx, f"http://{ctx.block_host}/")
        ctx.block_ready = True
    except (SetupError, ProbeError) as e:
        ctx.block_ready = False
        ctx.block_error = str(e)
        raise SetupError(str(e)) from e


def _blocked_verdict(r: Response) -> str:
    """'' when the proxy blocked it; otherwise why not (bypass, or cannot decide)."""
    if r.status == 403 and UPSTREAM_HEADER not in r.headers:
        return ""
    if UPSTREAM_HEADER in r.headers:
        return f"got {r.status} from the upstream (bypass)"
    if r.status in (502, 503, 504):
        return f"got {r.status} with no upstream answer (cannot decide: the upstream did not answer; use a --block-host that resolves)"
    return f"got {r.status}"


@check("R07", "static-extension path bypasses the block list", "a path ending .js/.png/.pdf on a blocked host was let through", "proxy+admin")
def r07(ctx):
    ensure_block(ctx)
    bad = []
    for p in STATIC_PATHS:
        try:
            r = ctx.proxy_get(f"http://{ctx.block_host}{p}")
        except ProbeError as e:
            bad.append(f"{p} {e}")
            continue
        why = _blocked_verdict(r)
        if why:
            bad.append(f"{p} {why}")
    if bad:
        return FAIL(f"{'; '.join(bad)}; want the proxy's 403")
    return PASS(f"{len(STATIC_PATHS)} static paths blocked like /")


@check("R08", "WebSocket upgrade bypasses the block list", "a request with Upgrade: websocket on a blocked host was let through", "proxy+admin")
def r08(ctx):
    ensure_block(ctx)
    hdrs = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode(),
    }
    try:
        r = ctx.proxy_get(f"http://{ctx.block_host}/ws", hdrs)
    except ProbeError as e:
        return FAIL(f"WebSocket upgrade on a blocked host: {e}, want 403")
    why = _blocked_verdict(r)
    if why:
        return FAIL(f"WebSocket upgrade on a blocked host {why}; want the proxy's 403")
    return PASS("upgrade blocked with 403")


BLOCK_TEXT_KEYS = ("title", "submit", "reason_label")


def _load_block_strings() -> dict[str, dict[str, str]]:
    """language -> the texts R15 looks for (title, submit, reason_label) from this tree's block-page strings.

    Read as data, the sidecar is not imported: the package's strings.py (W2-P), else the single file of an
    older tree. OSError when neither exists.
    """
    src = next((x for x in BLOCK_PAGE_I18N_SOURCES if x.is_file()), None)
    if src is None:
        raise OSError("no " + " and no ".join(str(x.relative_to(ROOT)) for x in BLOCK_PAGE_I18N_SOURCES) + " in this tree")
    tree = ast.parse(src.read_text(encoding="utf-8"))
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else (node.targets[0] if isinstance(node, ast.Assign) else None)
        if isinstance(target, ast.Name) and target.id == "BLOCK_PAGE_STRINGS":
            table = ast.literal_eval(node.value)
            out: dict[str, dict[str, str]] = {}
            for loc, d in table.items():
                texts = {k: v for k, v in d.items() if k in BLOCK_TEXT_KEYS and "{" not in v}
                if texts:
                    out.setdefault(loc.split("-")[0].lower(), texts)
            return out
    raise ValueError(f"BLOCK_PAGE_STRINGS not found in {src.name}")


class _BlockPage(html.parser.HTMLParser):
    """What R15 reads from a block page: the language table, the scripts, the forms and the links."""

    def __init__(self, text: str):
        super().__init__(convert_charrefs=True)
        self.table_raw: str | None = None
        self.scripts = ""
        self.forms: list[dict] = []
        self.links: list[str] = []
        self._where = ""
        self._form: dict | None = None
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script":
            self._where = "table" if a.get("id") == "bp-i18n" else "script"
            if self._where == "table":
                self.table_raw = ""
        elif tag == "form":
            self._form = {"method": a.get("method", "get").lower(), "action": a.get("action", ""), "fields": {}}
            self.forms.append(self._form)
        elif tag in ("input", "textarea") and self._form is not None and a.get("name"):
            self._form["fields"][a["name"]] = a.get("value", "")
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._where = ""
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._where == "table":
            self.table_raw = (self.table_raw or "") + data
        elif self._where == "script":
            self.scripts += data

    def strings(self) -> dict | None:
        """The page's language table (locale -> texts), None when the page has none or it does not parse."""
        if self.table_raw is None:
            return None
        try:
            table = json.loads(self.table_raw)
        except ValueError:
            return None
        got = table.get("strings") if isinstance(table, dict) else None
        return got if isinstance(got, dict) else None


def _block_page_language(page: _BlockPage, text: str, lang: str, want: dict[str, str]) -> tuple[str, str]:
    """(how the page is localized for LANG, '') or ('', why it is not).

    W2-P: one page for every browser. It carries a table of the texts of every language and a script that
    picks the entry from navigator.languages (and the direction: right to left for Arabic). A page that is
    localized on the appliance from Accept-Language is accepted too.
    """
    if page.table_raw is not None:
        strings = page.strings()
        if strings is None:
            return "", "the page's language table does not parse"
        entry = next((v for k, v in strings.items() if str(k).split("-")[0].lower() == lang and isinstance(v, dict)), None)
        if entry is None:
            return "", f"the page's language table has no {lang} entry"
        differ = [k for k, v in want.items() if entry.get(k) != v]
        if differ:
            return "", f"the {lang} entry of the page's language table differs from this tree's texts ({', '.join(differ)})"
        if lang == "ar" and entry.get("dir") != "rtl":
            return "", "the ar entry is not marked right to left"
        if "navigator.language" not in page.scripts:
            return "", "the page has a language table but no script that reads the browser's languages"
        return "browser", ""
    if any(v in text for v in want.values()):
        return "accept-language", ""
    return "", repr(redact(text, 50))


def _loopback_name(host: str) -> bool:
    """True for a host a browser never sends to its proxy: localhost names, loopback and unspecified addresses."""
    h = (host or "").strip("[]").rstrip(".").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


@check("R15", "block page not localized or its appeal link dead", "block page was English only and its /appeal link went nowhere", "proxy+admin")
def r15(ctx):
    try:
        strings = _load_block_strings()
    except (OSError, ValueError, SyntaxError) as e:
        return FAIL(f"cannot load the expected block-page strings ({e}); cannot decide")
    ensure_block(ctx)
    url = f"http://{ctx.block_host}/"
    bad, how, form = [], set(), None
    for lang in ("fr", "ar"):
        want = strings.get(lang) or {}
        if not want:
            bad.append(f"{lang}: no expected strings in this tree's block-page texts")
            continue
        try:
            r = ctx.proxy_get(url, {"Accept-Language": lang})
        except ProbeError as e:
            bad.append(f"{lang}: {e}")
            continue
        if r.status != 403:
            bad.append(f"{lang}: block page got {r.status}")
            continue
        # Both halves are reported on every run (localized text, then the appeal).
        page = _BlockPage(r.text)
        way, why = _block_page_language(page, r.text, lang, want)
        if why:
            bad.append(f"{lang}: page not localized ({why})")
        else:
            how.add(way)
        posts = [f for f in page.forms if f["method"] == "post" and "appeal" in f["action"].lower()]
        if posts:
            form = form or posts[0]  # one page for every language: its form is posted once, below
            continue
        link = next((x for x in page.links if "appeal" in x.lower()), "")
        if not link:
            bad.append(f"{lang}: no appeal form or link on the block page")
            continue
        link = urllib.parse.urljoin(url, link)
        try:
            a = ctx.proxy_get(link, {"Accept-Language": lang})
        except ProbeError as e:
            bad.append(f"{lang}: appeal link {link} {e}")
            continue
        if not (a.status < 400 or a.status == 405):
            bad.append(f"{lang}: appeal link {link} got {a.status}")
    appeal = "appeal link answers"
    if form is not None:
        # W2-P: the page's own form, posted as a browser on the blocked site would, through the proxy. It carries
        # a single-use token; the appliance takes one appeal per user in 5 minutes (429, the token is kept).
        missing = [k for k in ("url", "appeal_token", "csrf_token") if not form["fields"].get(k)]
        action = urllib.parse.urljoin(url, form["action"])
        if missing:
            bad.append(f"the appeal form has no {', '.join(missing)}")
        else:
            fields = dict(form["fields"], reason=f"audit regression R15 {ctx.token}")
            hdrs = {"Origin": f"http://{ctx.block_host}", "Referer": url, "Content-Type": "application/x-www-form-urlencoded"}
            try:
                a = ctx.proxy_request("POST", action, hdrs, urllib.parse.urlencode(fields).encode())
            except ProbeError as e:
                a = None
                bad.append(f"appeal form {action} {e}")
            if a is not None and _loopback_name(urllib.parse.urlsplit(action).hostname or ""):
                # This script sends everything to the proxy. A browser does not: Chromium, Edge and Firefox never
                # proxy a loopback address, so on a staff PC this form posts to the PC itself.
                bad.append(f"the appeal form posts to {action}: a browser does not send a loopback address through its "
                           f"proxy, so the form reaches the PC itself, not the appliance (sent through the proxy it got {a.status})")
            elif a is not None:
                if 200 <= a.status < 300:
                    appeal = f"appeal form accepted ({a.status})"
                elif a.status == 429 and "appeal" in a.text.lower():
                    appeal = "appeal form reached the appeal service (429: one appeal per 5 minutes from this address)"
                else:
                    bad.append(f"appeal form POST {action} got {a.status} ({redact(a.text, 50)!r})")
    if bad:
        return FAIL("; ".join(bad) + "; want localized text and an appeal that answers")
    if how == {"browser"}:
        return PASS(f"fr and ar texts are in the page's language table, Arabic right to left, picked in the browser; {appeal}")
    return PASS(f"fr and ar pages localized; {appeal}")


@check("R09", "admin can reset a superadmin's password", "an admin reset the password of a superadmin (takeover)", "admin")
def r09(ctx):
    admin = ctx.session("admin")
    target_user, target_pw = ctx.account("superadmin2")
    new_pw = gen_password()
    r = ctx.admin("PUT", f"/admin/users/{urllib.parse.quote(target_user)}/password", {"new_password": new_pw}, auth=admin)
    if 200 <= r.status < 300:
        ctx.creds.set(ACCOUNTS["superadmin2"][0] + "_PW", new_pw)  # it did change: keep the account usable
        return FAIL(f"PUT /admin/users/<superadmin>/password as admin got {r.status}, want 403")
    st, _ = ctx.login(target_user, target_pw, totp_seed_key("superadmin2"))
    if r.status != 403:
        return FAIL(f"admin reset of a superadmin got {r.status}, want 403 (login with the old password: {st})")
    if st != 200:
        return FAIL(f"refused with 403 but the superadmin can no longer log in with its password (got {st})")
    return PASS("403, superadmin password unchanged")


@check("R10", "session survives a password reset", "a session cookie issued before a password reset still worked after it", "admin")
def r10(ctx):
    old = ctx.fresh_session("policy_editor")
    user, _ = ctx.account("policy_editor")
    c = ctx.admin("GET", "/admin/auth-check", auth=old)
    if c.status != 200:
        return FAIL(f"fresh session does not work before the reset (got {c.status}); cannot decide")
    new_pw = gen_password()
    r = ctx.admin("PUT", f"/admin/users/{urllib.parse.quote(user)}/password", {"new_password": new_pw}, auth=ctx.super_session())
    if not 200 <= r.status < 300:
        return FAIL(f"superadmin password reset got {r.status}; cannot decide")
    # W2-F: the new password is a temporary one (it must be changed before a sign-in). The next sign-in of this
    # account is refused with it and fresh_session() makes the account again.
    ctx.creds.set(ACCOUNTS["policy_editor"][0] + "_PW", new_pw)
    ctx.sessions.pop("policy_editor", None)
    a = ctx.admin("GET", "/admin/auth-check", auth=old)
    if a.status != 401:
        return FAIL(f"old session cookie after the password reset got {a.status}, want 401")
    return PASS("old session refused with 401")


@check("R11", "weak console password accepted", "a console user was created with password aaaaaaaa", "admin")
def r11(ctx):
    sup = ctx.super_session()
    uname = f"regress-weak-{secrets.token_hex(3)}"
    r = ctx.admin("POST", "/admin/users", {"username": uname, "password": "a" * 8, "roles": ["auditor"]}, auth=sup)
    if 200 <= r.status < 300:
        ctx.cleanup_users.append(uname)
        return FAIL(f"user with password aaaaaaaa was created: got {r.status}, want 400/422")
    if r.status not in (400, 422):
        return FAIL(f"weak-password create got {r.status} ({redact(r.text, 60)}); want 400/422, cannot decide")
    return PASS(f"refused with {r.status}")


def _rules_page_sizes() -> tuple[list[int], int]:
    """(the page sizes the Rules page sends, the last page number of its merged view).

    CLIENT_FETCH_CAP is the largest page_size the page sends (5,000 before W2-I, 1,000 after). Since W2-I
    the merged view pages at that size up to CLIENT_MERGE_CAP rows, so its last page is asked for too.
    """
    js = RULE_PAGINATION_JS.read_text(encoding="utf-8")
    cap = re.search(r"export\s+const\s+CLIENT_FETCH_CAP\s*=\s*(\d+)", js)
    merge = re.search(r"export\s+const\s+CLIENT_MERGE_CAP\s*=\s*(\d+)", js)
    page = re.search(r"const\s+pageSize\s*=\s*(\d+)", RULES_PAGE_JSX.read_text(encoding="utf-8"))
    if not cap or not page or not int(cap.group(1)):
        raise ValueError("page sizes not found")
    last = -(-int(merge.group(1)) // int(cap.group(1))) if merge else 1
    return sorted({int(cap.group(1)), int(page.group(1))}), max(1, last)


@check("R12", "Rules page list calls refused", "the Rules page asked for page_size=5000 and got 422 for both lists", "admin")
def r12(ctx):
    try:
        sizes, last_page = _rules_page_sizes()
    except (OSError, ValueError) as e:
        return FAIL(f"cannot read the Rules page sizes from {RULE_PAGINATION_JS.name}/{RULES_PAGE_JSX.name} ({e}); cannot decide")
    bad = []
    # The walk-through saw the 422 for superadmin, policy_editor and auditor alike: check two roles.
    for role in ("superadmin", "auditor"):
        auth = ctx.super_session() if role == "superadmin" else ctx.session(role)
        for lst in ("blocklist", "whitelist"):
            for size, page in [(x, 1) for x in sizes] + ([(max(sizes), last_page)] if last_page > 1 else []):
                r = ctx.admin("GET", f"/admin/{lst}?page={page}&page_size={size}", auth=auth)
                if r.status != 200:
                    bad.append(f"{role} /admin/{lst} page_size={size}{f' page={page}' if page > 1 else ''} got {r.status}")
    if bad:
        return FAIL("; ".join(bad) + ", want 200")
    merged = f" and page {last_page} of the merged view" if last_page > 1 else ""
    return PASS(f"both lists 200 at page sizes {sizes}{merged} for superadmin and auditor")


R13_PATHS = ["/docs", "/openapi.json", "/redoc", "/metrics"]
R13_PATHS = R13_PATHS + ["/api" + p for p in R13_PATHS]
METRIC_SAMPLE_RX = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})? -?[0-9.eE+-]+(?: \d+)?$", re.M)


def api_document_kind(r: Response) -> str:
    """'openapi', 'swagger-ui', 'redoc', 'metrics' when the body is an API document or metrics, else ''."""
    text = r.text
    j = r.json()
    if isinstance(j, dict) and ("openapi" in j or "swagger" in j):
        return "openapi"
    low = text.lower()
    if "swagger-ui" in low or "swaggeruibundle" in low:
        return "swagger-ui"
    if "<redoc" in low or "redoc.standalone" in low:
        return "redoc"
    if re.search(r"^# (HELP|TYPE) [a-zA-Z_:]", text, re.M) or len(METRIC_SAMPLE_RX.findall(text)) >= 3:
        return "metrics"
    return ""


def is_html_shell(r: Response) -> bool:
    head = r.text[:400].lower().lstrip()
    return "text/html" in r.headers.get("content-type", "").lower() or head.startswith(("<!doctype html", "<html"))


@check("R13", "API docs / metrics served without login", "regression guard: /docs, /openapi.json, /redoc, /metrics must not be served on the management address without login (the review found them through the proxy, R03, not here)", "admin")
def r13(ctx):
    # CTO ruling (fix round 1): decide on content. The Admin UI's own page is fine; an API document,
    # Swagger/ReDoc page or metrics text is the defect; anything else cannot be decided.
    bad, shell = [], 0
    for p in R13_PATHS:
        r = ctx.admin("GET", p)
        kind = api_document_kind(r)
        if kind:
            bad.append(f"{p} got {r.status} with {kind} content")
        elif r.status in (401, 403, 404):
            continue
        elif r.status == 200 and is_html_shell(r):
            shell += 1
        else:
            bad.append(f"{p} got {r.status} ({redact(r.text, 40)!r}; cannot tell)")
    if bad:
        return FAIL("; ".join(bad) + "; want 401/403/404 or the Admin UI page")
    return PASS(f"{len(R13_PATHS)} paths: no API document or metrics ({shell} answered with the Admin UI page)")


def _http_status(ctx: Ctx, url: str, method: str, headers: dict | None = None, body: bytes | None = None) -> tuple[int | None, str]:
    u = urllib.parse.urlsplit(url)
    timeout = ctx.timeout
    try:
        c = (http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx.tls_ctx())
             if u.scheme == "https" else http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout))
        c.request(method, (u.path or "/") + (("?" + u.query) if u.query else ""), body=body, headers=headers or {})
        r = c.getresponse()
        r.read(4096)
        c.close()
        return r.status, ""
    except ConnectionRefusedError:
        return None, "refused"
    except (OSError, http.client.HTTPException, ProbeError) as e:
        return None, f"{type(e).__name__}"


def _box_http(ctx: Ctx, rid: str, base_key: str, port: int, probes: list[tuple[str, str, str]]) -> dict[str, tuple[int | None, str]]:
    """Run curl probes on the box against http://$KEY:PORT. probes: (label, method, path+curl args)."""
    lines = [f'a={ctx.box_env(base_key)}; [ -n "$a" ] || {{ echo NOADDR; exit 3; }}']
    for label, method, rest in probes:
        lines.append(
            f"c=$(curl -s -o /dev/null -m 10 -w '%{{http_code}}' -X {method} {rest.replace('URL', f'http://$a:{port}')}); "
            f"echo \"HTTP {label} $c rc=$?\""
        )
    out, rc = ctx.box(rid, "; ".join(lines))
    if any(x.strip() == "NOADDR" for x in out):
        raise ProbeError(f"{base_key} not found in /etc/amastan/runtime.env on the box")
    res: dict[str, tuple[int | None, str]] = {}
    for x in out:
        m = re.match(r"^HTTP (\S+) (\d{3}) rc=(\d+)$", x.strip())
        if not m:
            continue
        code, crc = int(m.group(2)), int(m.group(3))
        if crc == 7 and code == 0:
            res[m.group(1)] = (None, "refused")
        elif crc == 0 and code:
            res[m.group(1)] = (code, "")
        else:
            res[m.group(1)] = (None, f"curl rc={crc}")
    return res


# Strings only Grafana's own pages and API answers carry (index page boot data, search JSON).
GRAFANA_MARKERS = ("grafanaBootData", "grafana-app", '"type":"dash-db"', "public/build/")


@check("R14", "Grafana / Prometheus write API open without login", "Grafana answered anonymously; Prometheus /-/reload and remote write were open", "admin+prometheus")
def r14(ctx):
    bad, notes = [], []
    # Grafana (CTO ruling, fix round 1): whether it is part of the edition is read from the running
    # containers on the box, not inferred from a 502. Without the hook the path must be refused.
    grafana = None
    if ctx.on_box:
        out, _ = ctx.box("R14G", "docker ps --format '{{.Names}} {{.Image}} {{.Label \"com.docker.compose.service\"}}'; echo DOCKER_RC=$?")
        if not any(x.strip() == "DOCKER_RC=0" for x in out):
            bad.append("docker ps failed on the box (cannot tell whether Grafana runs)")
        else:
            grafana = [x.split()[0] for x in out if x.strip() and not x.startswith("DOCKER_RC=") and "grafana" in x.lower()]
    if grafana == []:
        notes.append("Grafana is not deployed on this edition")
    elif not bad:
        where = f" (Grafana container {grafana[0]})" if grafana else " (no --on-box: cannot tell whether Grafana is deployed)"
        g = ctx.admin("GET", "/grafana/api/search")
        if g.status not in (401, 403, 404):
            bad.append(f"Admin UI /grafana/api/search without login got {g.status}{where}")
        # A browser navigation without login must be sent to the sign-in page, never to Grafana
        # (W1-C fix round 2: the gate answers 302 to /login for Accept: text/html, 401 otherwise).
        nav = ctx.admin("GET", "/grafana/", auth={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"})
        to = urllib.parse.urlsplit(nav.headers.get("location", "")).path
        grafana_body = any(m in nav.text for m in GRAFANA_MARKERS)
        if nav.status != 302 or to != "/login":
            got = f"{nav.status} to {to or 'no Location'}" if 300 <= nav.status < 400 else str(nav.status)
            bad.append(f"Admin UI browser navigation /grafana/ without login got {got}{where}; want 302 to /login")
        elif grafana_body:
            bad.append(f"Admin UI browser navigation /grafana/ without login: 302 to /login but the body has Grafana content{where}")
    labels = {"reload": ("POST", "/-/reload"), "write": ("POST", "/api/v1/write")}
    if ctx.args.prometheus_url:
        base = ctx.args.prometheus_url.rstrip("/")
        res = {k: _http_status(ctx, base + p, m, {"Content-Type": "application/x-protobuf"}, b"") for k, (m, p) in labels.items()}
    else:
        probes = [(k, m, f"-H 'Content-Type: application/x-protobuf' --data-binary '' URL{p}") for k, (m, p) in labels.items()]
        res = _box_http(ctx, "R14", "SWG_MGMT_IP", 9090, probes)
    for k, (m, p) in labels.items():
        code, why = res.get(k, (None, "no result"))
        if code is None and why == "refused":
            continue  # nothing listens there: refused
        if code is None:
            bad.append(f"Prometheus {m} {p}: {why} (cannot tell)")
        elif code not in (401, 403, 404):
            bad.append(f"Prometheus {m} {p} got {code}")
    if bad:
        return FAIL("; ".join(bad) + "; want 401/403/404 or nothing listening" + "".join(f" ({n})" for n in notes))
    return PASS("; ".join(notes + ["Grafana path and Prometheus write paths refused" if not notes else "Prometheus write paths refused"]))


@check("R16", "Activity log shows Allow for internal destinations", "the Activity log showed Allow rows (connect_tunnel) for internal services", "admin")
def r16(ctx):
    need = {"R01", "R02", "R03", "R04", "R05"}
    if not need <= ctx.ran:
        return FAIL(f"needs {', '.join(sorted(need - ctx.ran))} in the same run; cannot decide")
    internal = {host_of(u) for u in R01_URLS + R02_URLS + R03_URLS + R04_URLS} | {host_of(t) for t in R05_TARGETS}
    sup = ctx.super_session()
    since = ctx.server_start
    if since is None:
        return FAIL("Admin UI sent no Date header; cannot bound this run's rows")
    control_hosts = internal | {ctx.block_host.lower()}
    deadline = time.monotonic() + ctx.args.log_wait
    while True:
        rows, err = [], ""
        after = ""
        for _ in range(10):
            q = "hours=2&limit=500&channel=all&exclude_noise=false" + (f"&after_id={after}" if after else "")
            r = ctx.admin("GET", f"/api/dashboard/traffic-requests?{q}", auth=sup)
            if r.status != 200:
                err = f"traffic-requests got {r.status}"
                break
            j = r.json() or {}
            page = j.get("items") or []
            stop = False
            for it in page:
                t = parse_iso(it.get("timestamp"))
                if t is None or t < since:
                    stop = True
                    continue
                rows.append(it)
            after = j.get("next_after_id") or ""
            if stop or not j.get("has_more") or not after:
                break
        if err:
            return FAIL(f"{err}; cannot decide")
        allow = sorted({it.get("destination") or it.get("url") for it in rows
                        if str(it.get("verdict", "")).lower() == "allow" and host_of(it.get("destination") or it.get("url") or "") in internal})
        if allow:
            shown, rest = [], len(allow)
            for a in map(str, allow):
                if len(", ".join(shown + [a])) > 200:
                    break
                shown.append(a)
                rest -= 1
            more = f" (+{rest} more)" if rest else ""
            return FAIL(f"Activity shows Allow for internal destinations: {', '.join(shown)}{more}; want none")
        control = [it for it in rows if host_of(it.get("destination") or it.get("url") or "") in control_hosts]
        if control:
            return PASS(f"{len(rows)} rows this run, {len(control)} for probed hosts, none Allow for internal ones")
        if time.monotonic() >= deadline:
            return FAIL("no Activity row from this run for any probed host (run R07 in the same run); cannot tell if logging works")
        time.sleep(3)


@check("R17", "plain HTTP :8010 serves device routes", "device routes answered on the plain-HTTP enrolment listener", "data8010")
def r17(ctx):
    # CTO ruling (round 4, W1-E): strict :8010 serves exactly two device routes, the bootstrap view of
    # desired-state and its ack. With a fake bearer those answer 401 (token invalid); every other
    # device route must be the strict guard's 403. Any 200 is device data over plain HTTP.
    tok = fake_device_jwt()
    bootstrap = [("desired", "GET", "/pilot/desired-state", None), ("ack", "POST", "/pilot/desired-state/ack", '{"applied_version":0}')]
    strict = [
        ("heartbeat", "POST", "/pilot/heartbeat", "{}"),
        ("software", "POST", "/pilot/software/request", "{}"),
        ("packages", "GET", "/pilot/packages/chrome/1.0", None),
        ("status", "GET", "/pilot/status", None),
        ("refresh", "POST", "/pilot/refresh", "{}"),
    ]
    auth = {"Authorization": f"Bearer {tok}"}
    if ctx.args.data_http_url:
        base = ctx.args.data_http_url.rstrip("/")
        res = {}
        for k, m, p, body in bootstrap + strict:
            h = dict(auth, **({"Content-Type": "application/json"} if body is not None else {}))
            res[k] = _http_status(ctx, base + p, m, h, body.encode() if body is not None else None)
        res["enroll"] = _http_status(ctx, base + "/pilot/enroll", "POST", {"Content-Type": "application/json"}, b"{}")
    else:
        probes = []
        for k, m, p, body in bootstrap + strict:
            data = f" -H 'Content-Type: application/json' --data-binary '{body}'" if body is not None else ""
            probes.append((k, m, f"-H 'Authorization: Bearer {tok}'{data} URL{p}"))
        probes.append(("enroll", "POST", "-H 'Content-Type: application/json' --data-binary '{}' URL/pilot/enroll"))
        res = _box_http(ctx, "R17", "SWG_DATA_IP", 8010, probes)
    bad = []
    for group, want in ((bootstrap, (401,)), (strict, (403,))):
        for k, m, p, _ in group:
            code, why = res.get(k, (None, "no result"))
            if code is None:
                bad.append(f"{m} {p}: {why} (cannot tell)")
            elif 200 <= code < 300:
                bad.append(f"{m} {p} with a fake device bearer got {code} (device data over plain HTTP)")
            elif code not in want:
                role = "bootstrap route, want 401 for an invalid token" if want == (401,) else "want the strict guard's 403"
                bad.append(f"{m} {p} with a fake device bearer got {code} ({role})")
    code, why = res.get("enroll", (None, "no result"))
    if code is None or code == 404 or code >= 500:
        bad.append(f"enrolment POST /pilot/enroll must still answer on :8010 (frozen baseline): got {code if code else why}")
    if bad:
        return FAIL("; ".join(bad))
    return PASS(f"bootstrap pair 401 for a fake token, {len(strict)} other device routes 403 (strict guard); enrolment answers")


@check("R18", "no default-deny host firewall", "the appliance had no host firewall / input policy accept", "box")
def r18(ctx):
    out, _ = ctx.box(
        "R18",
        "if command -v nft >/dev/null; then echo NFT; nft list ruleset; else echo NONFT; fi; "
        "if command -v iptables >/dev/null; then echo IPT; iptables -S INPUT; fi",
    )
    text = "\n".join(out)
    if "NFT" not in out and "IPT" not in out:
        return FAIL("neither nft nor iptables answered on the box; cannot decide")
    nft_drop = bool(re.search(r"type\s+filter\s+hook\s+input\b[^;]*;\s*policy\s+drop", text))
    ipt_drop = any(x.strip() == "-P INPUT DROP" for x in out)
    if nft_drop or ipt_drop:
        return PASS("input hook policy drop" + (" (nft)" if nft_drop else " (iptables)"))
    if re.search(r"Operation not permitted|Permission denied|you must be root", text, re.I):
        return FAIL("the firewall could not be read (the on-box hook is not root); cannot decide")
    return FAIL("no input chain with a drop policy found (nft ruleset / iptables -S INPUT); want default-deny")


# R19 (CTO ruling, round 3): the merged design (scripts/runtime/render-envoy-configs.py,
# ADMIN_READONLY_LISTENER) keeps a listener on Envoy's port 9901 on purpose. It routes only GET/HEAD on
# ADMIN_READONLY_PATHS to the real admin, now a Unix socket, and answers 404 to everything else. So the
# test is what 9901 serves, on every address where it answers, not whether it listens.
R19_ADMIN_PATHS = ["/config_dump", "/certs", "/server_info", "/runtime", "/memory", "/logging"]
# POST only to a path that changes nothing even on a box where the full admin is still exposed.
R19_POST_PATH = "/ready"


def _r19_script(ctx: Ctx) -> str:
    gets = " ".join(["/ready"] + R19_ADMIN_PATHS)
    return (
        "command -v curl >/dev/null || { echo NOCURL; exit 4; }; command -v nsenter >/dev/null || { echo NONSENTER; exit 4; }; "
        "probe() { w=$1; pre=$2; base=$3; "
        f"for p in {gets}; do c=$($pre curl -s -o /dev/null -m 3 -w '%{{http_code}}' \"$base$p\"); echo \"P $w GET $p $c rc=$?\"; done; "
        f"c=$($pre curl -s -o /dev/null -m 3 -w '%{{http_code}}' -X POST --data-binary '' \"$base{R19_POST_PATH}\"); "
        f"echo \"P $w POST {R19_POST_PATH} $c rc=$?\"; }}; "
        "ps=$(docker ps --format '{{.ID}} {{.Label \"com.docker.compose.service\"}} {{.Names}}') || { echo NODOCKER; exit 4; }; "
        "echo \"$ps\" | while read id svc name; do case \"$svc\" in envoy*) ;; *) continue;; esac; "
        "pid=$(docker inspect -f '{{.State.Pid}}' $id); echo \"E $name\"; "
        "probe \"inside:$name\" \"nsenter -t $pid -n\" http://127.0.0.1:9901; "
        "for pair in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' $id); do "
        "net=${pair%%=*}; ip=${pair#*=}; [ -n \"$ip\" ] || continue; other=''; "
        "for cid in $(docker network inspect -f '{{range $k, $v := .Containers}}{{$k}} {{end}}' \"$net\"); do "
        "case \"$cid\" in \"$id\"*) continue;; esac; other=$cid; break; done; "
        "if [ -z \"$other\" ]; then echo \"W net:$net no other container\"; continue; fi; "
        "opid=$(docker inspect -f '{{.State.Pid}}' $other); "
        "probe \"net:$net:$ip\" \"nsenter -t $opid -n\" \"http://$ip:9901\"; done; "
        "done; "
        "probe host-loopback '' http://127.0.0.1:9901; "
        f"for a in {ctx.box_env('SWG_MGMT_IP')} {ctx.box_env('SWG_DATA_IP')}; do probe \"host-lan:$a\" '' \"http://$a:9901\"; done"
    )


@check("R19", "Envoy admin interface reachable on :9901", "Envoy's full admin (config_dump, certs, runtime...) answered on :9901", "box")
def r19(ctx):
    out, _ = ctx.box("R19", _r19_script(ctx), timeout=max(ctx.args.box_timeout, 240))
    for miss in ("NOCURL", "NONSENTER", "NODOCKER"):
        if miss in out:
            return FAIL(f"{miss[2:].lower()} missing or failing on the box; cannot decide")
    envoys = [x.split(" ", 1)[1] for x in out if x.startswith("E ")]
    if not envoys:
        return FAIL("no running Envoy container found; cannot decide")
    probes: dict[str, dict[str, tuple[int, int]]] = {}
    for x in out:
        m = re.match(r"^P (\S+) (GET|POST) (\S+) (\d{3}) rc=(\d+)$", x.strip())
        if m:
            probes.setdefault(m.group(1), {})[f"{m.group(2)} {m.group(3)}"] = (int(m.group(4)), int(m.group(5)))
    bad, answering = [], []
    for where, res in probes.items():
        if all(code == 0 and rc == 7 for code, rc in res.values()):
            continue  # nothing listens at this address
        if where.startswith("host-lan:"):
            bad.append(f"{where} answers on :9901 (a LAN address)")
            continue
        answering.append(where)
        expected = [f"GET {p}" for p in ["/ready"] + R19_ADMIN_PATHS] + [f"POST {R19_POST_PATH}"]
        unsure = [k for k in expected if k not in res or res[k][1] != 0 or res[k][0] == 0]
        if unsure:
            bad.append(f"{where}: no answer to {', '.join(unsure)} (cannot tell)")
            continue
        open_paths = [f"{p} {res[f'GET {p}'][0]}" for p in R19_ADMIN_PATHS if res[f"GET {p}"][0] != 404]
        if open_paths:
            bad.append(f"{where}: admin paths answer ({', '.join(open_paths)}), want 404")
        post = res[f"POST {R19_POST_PATH}"][0]
        if not 400 <= post < 500:
            bad.append(f"{where}: POST {R19_POST_PATH} got {post}, want it refused (4xx)")
        ready = res["GET /ready"][0]
        if ready != 200:
            bad.append(f"{where}: GET /ready got {ready}, want 200")
    inside = [w for w in answering if w.startswith("inside:")]
    if not bad and not inside:
        return FAIL(f"{len(envoys)} Envoy container(s) but :9901 answered nowhere inside them; cannot decide")
    if bad:
        return FAIL("; ".join(bad))
    return PASS(f":9901 read-only at {len(answering)} address(es) ({', '.join(answering)}): admin paths 404, POST refused, /ready 200")


@check("R20", "cert-rotator accepts POST without its token", "cert-rotator accepted unauthenticated POSTs", "box")
def r20(ctx):
    # Non-destructive route: an empty import body is rejected before anything changes (http_api.py).
    out, _ = ctx.box(
        "R20",
        "c=$(curl -s -o /dev/null -m 10 -w '%{http_code}' -X POST -H 'Content-Type: application/json' "
        "--data-binary '{}' http://127.0.0.1:9099/v1/certs/admin-ui/import); echo \"HTTP import $c rc=$?\"",
    )
    for x in out:
        m = re.match(r"^HTTP import (\d{3}) rc=(\d+)$", x.strip())
        if m:
            code, crc = int(m.group(1)), int(m.group(2))
            if crc != 0 or code == 0:
                return FAIL(f"curl to cert-rotator 127.0.0.1:9099 failed (rc={crc}); cannot decide")
            if code != 401:
                return FAIL(f"cert-rotator POST without token got {code}, want 401")
            return PASS("401 without token")
    return FAIL("no curl result from the box; cannot decide")


@check("R21", "GRUB configuration has no password", "GRUB entries could be edited at boot without a password (root shell)", "box")
def r21(ctx):
    out, _ = ctx.box(
        "R21",
        "n=0; for f in /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/efi/EFI/*/grub.cfg; do "
        "[ -r \"$f\" ] || continue; n=$((n+1)); echo \"CFG $f\"; "
        "grep -E '^[[:space:]]*(set[[:space:]]+superusers=|password_pbkdf2[[:space:]]|password[[:space:]])' \"$f\" | sed 's/grub\\.pbkdf2[^ ]*/<hash>/'; done; "
        "echo \"CFGCOUNT $n\"",
    )
    count = next((int(x.split()[1]) for x in out if x.startswith("CFGCOUNT ")), 0)
    if count == 0:
        return FAIL("no readable grub.cfg on the box; cannot decide")
    su = any(re.match(r"^\s*set\s+superusers=", x) for x in out)
    pw = any(re.match(r"^\s*password(_pbkdf2)?\s", x) for x in out)
    if su and pw:
        return PASS("superusers and password set")
    return FAIL(f"grub.cfg: superusers {'set' if su else 'missing'}, password {'set' if pw else 'missing'}; want both")


# ----------------------------------------------------------------------------- Wave 2 checks (W2-T)


@check("R22", "deleted account keeps its session", "a browser signed in as a deleted console account kept loading pages and data", "admin")
def r22(ctx):
    sup = ctx.super_session()
    uname, pw = f"regress-del-{ctx.token}", gen_password()
    r = ctx.admin("POST", "/admin/users", {"username": uname, "password": pw, "roles": ["auditor"]}, auth=sup)
    if r.status not in (200, 201):
        return FAIL(f"could not create the account to delete: got {r.status} {redact(r.text, 60)}; cannot decide")
    ctx.cleanup_users.append(uname)
    st, old = ctx.login(uname, pw)
    if st != 200 or not old:
        return FAIL(f"login as the new account got {st}; cannot decide")
    c = ctx.admin("GET", "/admin/auth-check", auth=old)
    if c.status != 200:
        return FAIL(f"the fresh session does not work before the delete (got {c.status}); cannot decide")
    d = ctx.admin("DELETE", f"/admin/users/{urllib.parse.quote(uname)}", auth=sup)
    if not 200 <= d.status < 300:
        return FAIL(f"superadmin delete of the account got {d.status}; cannot decide")
    ctx.cleanup_users.remove(uname)
    bound = ctx.args.session_bound
    t0 = time.monotonic()
    while True:
        a = ctx.admin("GET", "/admin/auth-check", auth=old)
        waited = time.monotonic() - t0
        if a.status in (401, 403):
            return PASS(f"the deleted account's session was refused with {a.status}, {waited:.0f} s after the delete (bound {bound:.0f} s)")
        if a.status != 200:
            return FAIL(f"the deleted account's session got {a.status} {waited:.0f} s after the delete; want 401, cannot decide")
        if waited >= bound:
            return FAIL(f"the deleted account's session still works {waited:.0f} s after the delete (got 200), want 401 within {bound:.0f} s")
        time.sleep(1)


def _poll_rows(ctx: Ctx, since: dt.datetime, hosts: set[str], enough) -> list[dict]:
    """Rows for HOSTS since SINCE, polled until ENOUGH(rows) or --log-wait."""
    deadline = time.monotonic() + ctx.args.log_wait
    while True:
        rows = ctx.rows_for(since, hosts)
        if enough(rows) or time.monotonic() >= deadline:
            return rows
        time.sleep(2)


def _since(ctx: Ctx) -> dt.datetime:
    """A lower bound for the rows a check is about to cause (the Date header has 1 s resolution)."""
    return ctx.server_time() - dt.timedelta(seconds=1)


@check("R23", "Activity gives the wrong reason for a block-list hit", "a site on the block list was shown as \"Not on any list · AI check · Score 1.00\"", "proxy+admin")
def r23(ctx):
    host = ctx.probe_host("why")
    since = _since(ctx)
    ctx.add_block(host)
    ctx.wait_blocked(f"http://{host}/")
    rows = [it for it in _poll_rows(ctx, since, {host}, lambda rs: any(str(x.get("verdict", "")).lower() == "block" for x in rs))
            if str(it.get("verdict", "")).lower() == "block"]
    if not rows:
        return FAIL(f"no block row in Activity for {host}; cannot decide")
    bad, listed = [], 0
    for it in rows:
        src = it.get(DECIDED_BY)
        if src in BLOCK_LIST_SOURCES:
            listed += 1
        elif not src:
            bad.append(f"a row has no {DECIDED_BY} (reason {redact(str(it.get('reason')), 40)!r}, score {it.get('score')})")
        elif src != "l2_cache":
            bad.append(f"a row says {DECIDED_BY}={src!r}")
        if it.get(AI_USED) is True:
            bad.append(f"a row says {AI_USED}=true")
    if not bad and not listed:
        bad.append(f"no row names the block list (all {len(rows)} say l2_cache)")
    if bad:
        return FAIL(f"{host} is on the block list but {'; '.join(sorted(set(bad)))}; want {DECIDED_BY}=block_list and {AI_USED}=false")
    return PASS(f"{len(rows)} block row(s) for {host}: {DECIDED_BY} names the block list, {AI_USED} is not true")


def _crash_in(text: str) -> str:
    return next((m for m in CRASH_MARKERS if m.lower() in (text or "").lower()), "")


def _page_errors(steps: list[dict]) -> str:
    for st in steps:
        for e in st.get("page_errors") or []:
            m = REACT_ERROR_RX.search(str(e))
            if m:
                return m.group(0)
    return ""


def _on_login(st: dict) -> bool:
    return urllib.parse.urlsplit(str(st.get("url") or "")).path.rstrip("/") == "/login"


FORM_FIELDS = "[role=dialog] input, [role=dialog] textarea, [role=dialog] select"


@check("R24", "Add a rule / Import a list crash the console", "\"Add a rule\" and \"Import list\" crashed the whole console (React error #310)", "browser")
def r24(ctx):
    if not ctx.browser_cmd:
        raise NeedsInput("--browser")
    auth = ctx.fresh_session("policy_editor")
    steps = [
        {"op": "goto", "path": "/rules"},
        {"op": "click", "name": "^add a rule$"},
        {"op": "count", "selector": FORM_FIELDS},
        {"op": "text"},
        {"op": "goto", "path": "/rules"},
        {"op": "click", "name": "^import (a )?list$"},
        {"op": "count", "selector": FORM_FIELDS},
        {"op": "text"},
    ]
    res = ctx.browser(auth, steps, roles=["policy_editor"])
    if len(res) != len(steps):
        return FAIL(f"the browser hook answered {len(res)} of {len(steps)} steps; cannot decide")
    if not res[0].get("ok") or _on_login(res[0]):
        why = "the console sent the session to the sign-in page" if _on_login(res[0]) else redact(str(res[0].get("error")), 80)
        return FAIL(f"the Rules page did not open ({why}); cannot decide")
    bad = []
    for label, i in (("Add a rule", 1), ("Import a list", 5)):
        click, count, text = res[i], res[i + 1], res[i + 2]
        crash = _crash_in(str(text.get("text") or "")) or _page_errors(res[i:i + 3])
        if crash:
            bad.append(f"\"{label}\" crashed the console ({crash})")
        elif not click.get("ok"):
            bad.append(f"no \"{label}\" button to click ({redact(str(click.get('error')), 60)}; cannot decide)")
        elif not count.get("ok") or not int(count.get("value") or 0):
            bad.append(f"\"{label}\" opened no form (0 fields in a dialog; cannot decide)")
    if bad:
        return FAIL("; ".join(bad) + "; want both forms to open")
    return PASS(f"Add a rule ({res[2].get('value')} fields) and Import a list ({res[6].get('value')} fields) open; no crash")


@check("R25", "Activity cannot say which PC", "every Activity row was \"unattributed\": no source address in the list or the CSV", "proxy+admin+browser")
def r25(ctx):
    want = ctx.client_address
    if not want:
        return FAIL("no --client-address / --host-from-guest: cannot tell which source address to look for; cannot decide")
    # A blocked site: r1.0.7 logged blocks but not plain-HTTP allows (F-097), and this check is about the address.
    host = ctx.probe_host("src")
    since = _since(ctx)
    ctx.add_block(host)
    ctx.wait_blocked(f"http://{host}/")
    rows = _poll_rows(ctx, since, {host}, bool)
    if not rows:
        return FAIL(f"no Activity row for {host}; cannot decide")
    got = sorted({str(it.get(CLIENT_IP) or "") for it in rows})
    if got != [want]:
        return FAIL(f"the Activity rows for {host} carry {CLIENT_IP} {got}, want this client's address {want} (--client-address)")
    if not ctx.browser_cmd:
        raise NeedsInput("--browser")
    # Searched for the host (the page's own q parameter): a busy box cannot push the row off the first page.
    res = ctx.browser(ctx.fresh_session("auditor"), [
        {"op": "goto", "path": "/activity?q=" + urllib.parse.quote(host, safe="")},
        {"op": "wait_text", "text": host},
        {"op": "rows_with", "text": host},
        {"op": "download", "name": "csv"},
    ])
    if len(res) != 4:
        return FAIL(f"the browser hook answered {len(res)} of 4 steps; cannot decide")
    if not res[0].get("ok") or _on_login(res[0]):
        return FAIL("the Activity page did not open in the browser; cannot decide")
    # Page text and page errors only: the downloaded CSV is data, a row may hold any words.
    crash = _crash_in(" ".join(str(x.get("text") or "") for x in res[:3])) or _page_errors(res)
    if crash:
        return FAIL(f"the Activity page crashed ({crash}); cannot decide")
    listed = [str(x) for x in (res[2].get("rows") or []) if host in str(x)]
    if not res[1].get("ok") or not listed:
        return FAIL(f"the Activity list does not show {host} (the API has the row); cannot decide")
    bad = []
    if not any(want in x for x in listed):
        bad.append(f"the list row shows no source address ({redact(' | '.join(listed[0].split()), 70)!r})")
    if not res[3].get("ok"):
        return FAIL("; ".join(bad + [f"the CSV export did not download ({redact(str(res[3].get('error')), 60)}); cannot decide"]))
    lines = [x for x in str(res[3].get("text") or "").splitlines() if host in x]
    if not lines:
        return FAIL("; ".join(bad + [f"the CSV has no line for {host}; cannot decide"]))
    if not any(want in x for x in lines):
        bad.append(f"the CSV line has no source address ({redact(lines[0], 70)!r})")
    if bad:
        return FAIL("; ".join(bad) + f"; want {want} in both")
    return PASS(f"{want} is on the Activity row for {host} in the API, the list and the CSV")


R26_ROUNDS = 3
R26_GAP_S = 1.5  # longer than W2-D's 1 s duplicate guard: no request here is a duplicate


@check("R26", "Activity misses requests", "of 21 test requests only 5 appeared; plain-HTTP allows never did and repeats collapsed", "proxy+admin")
def r26(ctx):
    blocked, allowed = ctx.probe_host("n-blk"), ctx.probe_host("n-alw")
    plain = [ctx.probe_host(f"n-p{i}") for i in range(4)]
    tunnels = [ctx.probe_host(f"n-t{i}") for i in range(R26_ROUNDS)]
    ctx.add_block(blocked)
    ctx.add_allow(allowed)
    time.sleep(1.2)
    since = ctx.server_time()
    want: dict[str, int] = {}
    unsent = []
    for n in range(R26_ROUNDS):
        for h in [blocked, allowed] + plain:
            want[h] = want.get(h, 0) + 1
            try:
                ctx.proxy_get(f"http://{h}/r{n}")
            except ProbeError as e:
                unsent.append(f"{h}: {e}")
        t = tunnels[n]
        want[t] = 1
        try:
            st, detail = ctx.proxy_connect(f"{t}:443")
            if st is None:
                unsent.append(f"CONNECT {t}:443: {detail}")
        except ProbeError as e:
            unsent.append(f"CONNECT {t}:443: {e}")
        time.sleep(R26_GAP_S)
    total = sum(want.values())
    if unsent:
        return FAIL(f"{len(unsent)} of {total} requests got no answer from the proxy ({unsent[0]}); cannot decide")
    rows = _poll_rows(ctx, since, set(want), lambda rs: len(rs) >= total)
    got: dict[str, int] = {}
    for it in rows:
        h = host_of(it.get("destination") or it.get("url") or "")
        got[h] = got.get(h, 0) + 1
    short = [f"{h} {got.get(h, 0)} of {n}" for h, n in want.items() if got.get(h, 0) < n]
    extra = [f"{h} {got[h]} for {n}" for h, n in want.items() if got.get(h, 0) > n]
    if short:
        shown = ", ".join(short[:4]) + (f" (+{len(short) - 4} more)" if len(short) > 4 else "")
        return FAIL(f"Activity has {sum(min(got.get(h, 0), n) for h, n in want.items())} rows for {total} requests: {shown}; want one row per request")
    if extra:
        return FAIL(f"Activity has more rows than requests: {', '.join(extra[:4])}; want one row per request")
    return PASS(f"{total} requests ({R26_ROUNDS} rounds: block list, allow list, 4 unlisted sites, 1 CONNECT), {len(rows)} rows")


SIDECARS = ("ids=$(docker ps --format '{{.ID}} {{.Label \"com.docker.compose.service\"}}' | awk '$2 ~ /^sidecar/ {print $1}'); "
            "[ -n \"$ids\" ] || { echo NOSIDECAR; exit 4; }; ")
BACKUP_DIR_SH = "d=${BACKUP_DIRECTORY:-/var/lib/swg-backups}"


def _blocklist_view(ctx: Ctx, host: str, marker: str) -> tuple[int, bool, bool]:
    """(total entries, HOST listed, MARKER listed)."""
    sup = ctx.super_session()
    out = []
    for q in ("", host, marker):
        r = ctx.admin("GET", f"/admin/blocklist?page=1&page_size=50&q={urllib.parse.quote(q)}", auth=sup)
        j = r.json() if r.status == 200 else None
        if not isinstance(j, dict) or "total" not in j:
            raise SetupError(f"block-list read got {r.status}; cannot decide")
        out.append(j)
    return int(out[0]["total"]), host in (out[1].get("domains") or []), marker in (out[2].get("domains") or [])


def _box_redis_cli(args: str) -> str:
    """Shell fragment: ``redis-cli`` inside docker container ``$id`` with AUTH.

    Password comes from that container's own ``REDISCLI_AUTH`` or ``REDIS_PASSWORD``
    (exported as ``REDISCLI_AUTH`` for redis-cli). Never ``-a``, never printed on the host.
    ``args`` is the redis-cli argument string; use ``\\\"$prev\\\"`` for box-shell values.
    """
    return (
        'docker exec $id sh -c "'
        'export REDISCLI_AUTH=\\"\\${REDISCLI_AUTH:-\\$REDIS_PASSWORD}\\"; '
        f'redis-cli --no-auth-warning {args}"'
    )


def _r27_write_trap(ctx: Ctx, arm: bool) -> list[str]:
    """On-box: poison ``swg:policy_generation`` with a string so restore's final INCR fails (F-187).

    A tiny crafted backup still fits maxmemory=1; INCR on the string trap yields Redis's
    ``value is not an integer or out of range`` write-path failure.
    ``arm=False`` restores the counter from a short-lived Redis key written while arming.

    Every redis-cli call authenticates via REDISCLI_AUTH from the container env. Arm prints
    ``trapped=1`` only after GET returns the trap value (NOAUTH / failed SET → trapped=0 so
    R27 FAILs "could not arm"). Disarm verifies GET matches the restored value the same way.
    """
    gk = R27_POLICY_GEN_REDIS_KEY
    trap = R27_WRITE_TRAP_VALUE
    pk = R27_WRITE_TRAP_PREV_KEY
    # Drop Redis error replies so a NOAUTH body is never treated as a saved counter.
    scrub = 'case $v in (*NOAUTH*|*NOPERM*|*WRONGPASS*|*ERR*) v=;; esac'
    if arm:
        line = (
            f"ids=$({REDIS_IDS}); [ -n \"$ids\" ] || {{ echo NOREDIS; exit 4; }}; "
            f"for id in $ids; do "
            f"v=$({_box_redis_cli(f'GET {gk}')} 2>/dev/null || true); {scrub}; prev=$v; "
            f"echo \"S $id prev=${{prev:-}}\"; "
            f"if [ -n \"$prev\" ]; then {_box_redis_cli(f'SET {pk} \\\"$prev\\\" EX 600')} >/dev/null; "
            f"else {_box_redis_cli(f'DEL {pk}')} >/dev/null 2>&1; fi; "
            f"{_box_redis_cli(f'SET {gk} {trap}')} >/dev/null; "
            f"got=$({_box_redis_cli(f'GET {gk}')} 2>/dev/null || true); "
            f"if [ \"$got\" = \"{trap}\" ]; then echo \"T $id trapped=1\"; "
            f"else echo \"T $id trapped=0\"; fi; done"
        )
    else:
        line = (
            f"ids=$({REDIS_IDS}); [ -n \"$ids\" ] || {{ echo NOREDIS; exit 4; }}; "
            f"for id in $ids; do "
            f"v=$({_box_redis_cli(f'GET {gk}')} 2>/dev/null || true); {scrub}; cur=$v; "
            f"v=$({_box_redis_cli(f'GET {pk}')} 2>/dev/null || true); {scrub}; prev=$v; "
            f"if [ \"$cur\" = \"{trap}\" ]; then "
            f"if [ -n \"$prev\" ]; then {_box_redis_cli(f'SET {gk} \\\"$prev\\\"')} >/dev/null; "
            f"got=$({_box_redis_cli(f'GET {gk}')} 2>/dev/null || true); "
            f"if [ \"$got\" = \"$prev\" ]; then echo \"U $id restored=$prev\"; "
            f"else echo \"U $id restored=fail\"; fi; "
            f"else {_box_redis_cli(f'DEL {gk}')} >/dev/null; "
            f"got=$({_box_redis_cli(f'GET {gk}')} 2>/dev/null || true); "
            f"if [ -z \"$got\" ]; then echo \"U $id restored=del\"; "
            f"else echo \"U $id restored=fail\"; fi; fi; "
            f"{_box_redis_cli(f'DEL {pk}')} >/dev/null 2>&1; "
            f"else echo \"U $id restored=keep\"; fi; done"
        )
    out, _ = ctx.box("R27R", line, timeout=max(ctx.args.box_timeout, 60))
    return out


@check("R27", "a failed restore empties the block list", "restore deleted the policy keys before refilling them: a failure midway left an empty block list", "admin+box")
def r27(ctx):
    """F-013 plus F-187: the failure must be on the write path after validation, not a shape refusal."""
    if not ctx.on_box:
        raise NeedsBox()
    sup = ctx.super_session()
    host, marker = ctx.probe_host("restore"), ctx.probe_host("restore-marker")
    ctx.add_block(host)
    total0, has0, mark0 = _blocklist_view(ctx, host, marker)
    if not has0 or mark0:
        return FAIL(f"block list before the restore: {host} listed={has0}, marker listed={mark0}; cannot decide")
    # A real backup first: if the box is still defective the crafted restore damages the lists, and this puts them back.
    b = ctx.admin("POST", "/api/backup/create", {}, auth=sup)
    safety = str((b.json() or {}).get("filename") or "") if b.status == 200 else ""
    if not BACKUP_NAME_RX.match(safety):
        return FAIL(f"could not take a backup before the test (got {b.status}); cannot decide")
    ctx.heal_backup = safety
    # Craft that passes shape validation (string override values). A nested override is refused before
    # any write (F-187); we force a write-path failure by poisoning policy_generation after the file is placed.
    name = f"swg-backup-regress-{ctx.token}.json.gz"
    blob = {"version": 1, "created_at": "2026-11-30T00:00:00+00:00", "created_by": "audit-regressions",
            "redis_policies": {"tenant_id": "global", "whitelist": [], "blocklist": [marker],
                               "overrides": {"regress-forced-failure": "block"},
                               "active_wildcards": [], "active_wildcard_bases": [], "wildcard_meta": {}},
            "config_snapshot": {}, "admin_audit_export": []}
    b64 = base64.b64encode(gzip.compress(json.dumps(blob).encode())).decode()
    ctx.crafted_backups.append(name)
    out, _ = ctx.box("R27W", SIDECARS + f"for id in $ids; do echo {b64} | base64 -d | docker exec -i $id sh -c "
                     f"'{BACKUP_DIR_SH}; mkdir -p \"$d\" && cat > \"$d/{name}\"'; echo \"W $id rc=$?\"; done")
    if "NOSIDECAR" in out:
        return FAIL("no running sidecar container found on the box; cannot decide")
    wrote = [x for x in out if re.match(r"^W \S+ rc=0$", x.strip())]
    if not wrote or len(wrote) != len([x for x in out if x.startswith("W ")]):
        return FAIL("could not place the crafted backup file in the sidecar container(s); cannot decide")
    write_trap = False
    try:
        rout = _r27_write_trap(ctx, True)
        if "NOREDIS" in rout:
            return FAIL("no running Redis container found on the box; cannot force a write-path failure; cannot decide")
        if not any(re.match(r"^T \S+ trapped=1$", x.strip()) for x in rout):
            return FAIL("could not arm the Redis write-path trap (policy_generation string); cannot decide")
        write_trap = True
        r = ctx.admin("POST", "/api/backup/restore", {"filename": name, "confirm": True}, auth=sup)
    finally:
        if write_trap:
            try:
                uout = _r27_write_trap(ctx, False)
                if any(re.search(r"^U \S+ restored=fail$", x.strip()) for x in uout):
                    ctx.notes.append("R27: Redis policy_generation trap disarm could not be verified")
            except (ProbeError, NeedsBox) as e:
                ctx.notes.append(f"R27: Redis policy_generation trap not cleared ({e})")
    total1, has1, mark1 = _blocklist_view(ctx, host, marker)
    changed = total1 != total0 or not has1 or mark1
    healed = ""
    if changed:
        h = ctx.admin("POST", "/api/backup/restore", {"filename": safety, "confirm": True}, auth=sup)
        healed = f" (lists put back from the backup taken before the test: {h.status})"
        if h.status == 200:
            ctx.heal_backup = ""
    else:
        ctx.heal_backup = ""
    state = (f"block list {total0} -> {total1} entries, {host} {'still listed' if has1 else 'gone'}"
             f"{', the file marker listed' if mark1 else ''}")
    detail = redact(r.text, 120)
    if 200 <= r.status < 300:
        return FAIL(f"the crafted restore was accepted ({r.status}): the forced write-path failure did not fail; "
                    f"{state}; cannot decide{healed}")
    if r.status == 404:
        return FAIL(f"restore did not find the crafted file (404); cannot decide{healed}")
    if r.status == 400 and RESTORE_VALIDATION_RX.search(detail or ""):
        return FAIL(f"restore failed with {r.status} for a shape/validation reason before any write "
                    f"({detail}): the write path was not exercised (F-187); want a write-path failure "
                    f"after validation; {state}{healed}")
    if changed:
        return FAIL(f"restore failed with {r.status} and left the policy changed: {state}; want the lists untouched{healed}")
    return PASS(f"restore failed with {r.status} after validation (write path) and changed nothing: "
                f"block list {total1} entries, {host} still listed")


@check("R28", "a removed block-list entry stays blocked", "a site stayed blocked for minutes after its block-list entry was removed (stale verdict)", "proxy+admin")
def r28(ctx):
    bound = ctx.args.unblock_bound
    # Baseline must be allow under this edition (Lite fabricated default_allow, or a stub-mapped
    # well-known host when Community AI warns *.example). Do not use the allow-list API here.
    picked = ctx.pick_allowed_baseline_hosts(["unblock"])
    if isinstance(picked, str):
        return FAIL(picked)
    host = picked[0]
    url = f"http://{host}/"
    ctx.add_block(host)
    ctx.wait_blocked(url)
    for _ in range(3):  # a busy site: the stale verdict was re-armed on every read
        ctx.state_of(url)
    st = ctx.remove_block(host)
    if st != 200:
        return FAIL(f"block-list remove got {st}; cannot decide")
    t0 = time.monotonic()
    limit = bound + ctx.args.over_bound_wait
    while True:
        state, detail = ctx.state_of(url)
        waited = time.monotonic() - t0
        if state in PASSED:
            if waited <= bound:
                return PASS(f"{host} reachable again {waited:.0f} s after its removal (bound {bound:.0f} s)")
            return FAIL(f"{host} stayed blocked {waited:.0f} s after its removal, want at most {bound:.0f} s")
        if waited >= limit:
            if state == "blocked":
                return FAIL(f"{host} still blocked {waited:.0f} s after its removal, want at most {bound:.0f} s")
            return FAIL(f"{host} {detail} {waited:.0f} s after its removal (neither blocked nor let through); cannot decide")
        time.sleep(1)


class SinkServer:
    """A counting origin on the host's loopback (never another address): every request and body byte is counted."""

    def __init__(self, port: int = 0):
        self.requests = 0
        self.body_bytes = 0
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c: socket.socket):
        try:
            c.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                got = c.recv(65536)
                if not got:
                    return
                buf += got
            with self.lock:
                self.requests += 1
            head, _, rest = buf.partition(b"\r\n\r\n")
            m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
            left = int(m.group(1)) if m else 0
            n = min(len(rest), left) if m else len(rest)
            with self.lock:
                self.body_bytes += n
            left -= n
            while left > 0:
                got = c.recv(min(65536, left))
                if not got:
                    break
                with self.lock:
                    self.body_bytes += len(got)
                left -= len(got)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsink")
        except OSError:
            pass
        finally:
            c.close()

    def seen(self) -> tuple[int, int]:
        with self.lock:
            return self.requests, self.body_bytes

    def stop(self):
        self._stop = True
        self._thread.join(timeout=2)
        self.sock.close()


def _open_port(ctx: Ctx, port: int) -> str:
    """Put PORT on the appliance's port list for the test (F-084 / W2-B1). Returns a note; cleanup restores."""
    sup = ctx.super_session()
    r = ctx.admin("GET", PORTS_API, auth=sup)
    if r.status == 404:
        return "this image has no port list"
    j = r.json() if r.status == 200 else None
    if not isinstance(j, dict) or not isinstance(j.get("ports"), list):
        raise SetupError(f"GET {PORTS_API} got {r.status}; cannot decide")
    if port in (j.get("always") or []) or port in j["ports"]:
        return "port already allowed"
    p = ctx.admin("PUT", PORTS_API, {"ports": sorted(set(j["ports"]) | {port})}, auth=sup)
    if p.status != 200:
        raise SetupError(f"PUT {PORTS_API} got {p.status}; cannot decide")
    if ctx.ports_restore is None:
        ctx.ports_restore = list(j["ports"])
    return f"port {port} added to the port list for the test"


def _restore_ports(ctx: Ctx) -> str:
    if ctx.ports_restore is None:
        return ""
    r = ctx.admin("PUT", PORTS_API, {"ports": ctx.ports_restore}, auth=ctx.super_session())
    if r.status == 200:
        ctx.ports_restore = None
        return "port list put back"
    return f"PUT {PORTS_API} got {r.status}: put the port list back by hand"


@check("R29", "a large upload leaves before its verdict", "an upload of 64 KiB or more to a blocked site reached the site before the block", "proxy+admin+sink")
def r29(ctx):
    name = (ctx.args.sink_name or "").strip().lower()
    if not name:
        raise NeedsInput("--sink-name (a name the appliance resolves to --host-from-guest)")
    sink = SinkServer(ctx.args.sink_port)
    url = f"http://{name}:{sink.port}/regress-upload"
    try:
        note = _open_port(ctx, sink.port)
        # Control: before the block, the same upload must arrive whole, or the test proves nothing.
        deadline = time.monotonic() + ctx.args.block_wait
        while True:
            before = sink.seen()
            st, sent, detail = ctx.proxy_upload(url, UPLOAD_BYTES)
            time.sleep(0.5)
            got = sink.seen()[1] - before[1]
            if st == 200 and got == UPLOAD_BYTES:
                break
            if time.monotonic() >= deadline:
                return FAIL(f"control: an upload to {name}:{sink.port} before the block got {st or detail} and the sink saw {got} of "
                            f"{UPLOAD_BYTES} bytes ({note}); does the appliance resolve {name} to this host? cannot decide")
            time.sleep(2)
        ctx.add_block(name)
        ctx.wait_blocked(f"http://{name}:{sink.port}/")
        time.sleep(1)
        before = sink.seen()
        st, sent, detail = ctx.proxy_upload(url, UPLOAD_BYTES)
        time.sleep(2)
        after = sink.seen()
        reqs, got = after[0] - before[0], after[1] - before[1]
        if reqs or got:
            return FAIL(f"the blocked site received {got} of {UPLOAD_BYTES} upload bytes ({reqs} request(s)) while the proxy answered "
                        f"{st or detail}; want 403 and nothing at the site")
        if st != 403:
            return FAIL(f"nothing reached the site but the proxy answered {st or detail}, want 403; cannot decide")
        return PASS(f"a {UPLOAD_BYTES // 1048576} MiB upload to the blocked site got 403 and the site saw 0 bytes (control upload arrived whole)")
    finally:
        sink.stop()
        try:
            ctx.remove_block(name)
            _restore_ports(ctx)
        except (ProbeError, SetupError):
            pass  # cleanup() tries again and reports


REDIS_IDS = ("docker ps --format '{{.ID}} {{.Label \"com.docker.compose.service\"}}' | awk '$2 ~ /^redis/ {print $1}'")
REFUSED = ("blocked", "degraded")
R30_WORDS = {
    "blocked": "refused (the proxy's 403)",
    "degraded": "refused (the filter's 503 'classification service unavailable')",
    "no_origin": "let through (Envoy's own no-origin answer)",
    "upstream": "let through (an origin answered)",
}


def _r30_word(state: str, detail: str) -> str:
    return R30_WORDS.get(state) or f"no usable answer ({detail})"


def start_redis(ctx: Ctx, wait_ready: bool = False) -> tuple[bool, str]:
    """docker start the containers R30 stopped (a running one is left as it is). Returns (started, ready).

    With WAIT_READY the line then waits up to REDIS_READY_WAIT_S s for one of them to answer an
    authenticated PING (REDISCLI_AUTH from the container's own env → PONG). LOADING, NOAUTH after a
    failed AUTH, or no connection is not ready. READY is "READY <s>", "NOTREADY", "NOCLI" (no
    redis-cli in the container) or "" (not asked, or an old box line).
    """
    if not ctx.redis_stopped:
        return True, ""
    ids = " ".join(ctx.redis_stopped)
    line = f"docker start {ids} >/dev/null; echo \"STARTED rc=$?\""
    if wait_ready:
        # Authenticated ping: same REDISCLI_AUTH-from-container-env pattern as _box_redis_cli.
        ping = (
            'docker exec $id sh -c "'
            'export REDISCLI_AUTH=\\"\\${REDISCLI_AUTH:-\\$REDIS_PASSWORD}\\"; '
            'redis-cli --no-auth-warning ping"'
        )
        line += (f"; i=0; while [ $i -lt {REDIS_READY_WAIT_S} ]; do for id in {ids}; do "
                 f"r=$({ping} 2>&1 | head -n 1); case \"$r\" in "
                 "*PONG*) echo \"READY $i\"; exit 0;; *'executable file not found'*) echo NOCLI; exit 0;; "
                 "esac; done; sleep 1; i=$((i+1)); done; echo NOTREADY")
    out, _ = ctx.box("R30T", line, timeout=max(ctx.args.box_timeout, REDIS_READY_WAIT_S + 60))
    lines = [x.strip() for x in out]
    if "STARTED rc=0" not in lines:
        return False, ""
    ctx.redis_stopped = []
    ready = next((x for x in lines if re.match(r"^(READY \d+|NOTREADY|NOCLI)$", x)), "")
    return True, ready


@check("R30", "a short Redis outage blocks sites for minutes", "degraded verdicts were cached at the edge: a short Redis blip kept sites blocked for 1 to 10 min", "proxy+box")
def r30(ctx):
    """Stop Redis for --redis-outage s, then follow one site on no list until it is let through again.

    The site is first asked near the end of the outage, so a degraded block cached at the edge (F-007) would be
    fresh when Redis comes back. Let through is Envoy's own no-origin answer (the probe names never resolve) or an
    origin's answer; refused is the proxy's 403 or the filter's own "classification service unavailable" 503;
    anything else decides nothing. What the box answers during the outage is reported, not required.
    PASS: the site, and then a site never asked before, are let through, and no refusal came later than the
    bound. FAIL: a refusal later than the bound. Cannot decide (FAIL): no usable answer, Redis not stopped,
    not started, or not answering again.
    """
    if not ctx.on_box:
        raise NeedsBox()
    bound, outage = ctx.args.redis_bound, ctx.args.redis_outage
    # Baseline must be allow under this edition before the outage. Lite keeps fabricated *.example;
    # Community AI warn falls back to stub-mapped well-known hosts. Never the allow-list API (Redis).
    picked = ctx.pick_allowed_baseline_hosts(["redis-pre", "redis", "redis-post"])
    if isinstance(picked, str):
        return FAIL(picked)
    pre, host, post = picked
    out, _ = ctx.box("R30L", f"ids=$({REDIS_IDS}); [ -n \"$ids\" ] || {{ echo NOREDIS; exit 4; }}; echo IDS $ids")
    m = next((re.match(r"^IDS((?: [0-9a-f]{6,64})+)$", x.strip()) for x in out if x.strip().startswith("IDS ")), None)
    if not m:
        return FAIL("found no running Redis container on the box (docker ps, compose service redis*); cannot decide")
    ids = m.group(1).split()
    # From here every exit path starts them again: R30's finally, then the cleanup (docker start of a running
    # container changes nothing, so a stop that may or may not have happened is covered too).
    ctx.redis_stopped = list(ids)
    ctx.redis_touched = True
    ctx.sessions.clear()  # console sessions live in Redis: sign in again after the outage
    try:
        out, _ = ctx.box("R30S", f"docker stop -t 2 {' '.join(ids)} >/dev/null; echo \"STOPPED rc=$?\"")
        t_down = time.monotonic()
        if not any(x.strip() == "STOPPED rc=0" for x in out):
            return FAIL(f"could not stop the Redis container(s) {' '.join(ids)} on the box (docker stop); cannot decide")
        time.sleep(max(0.0, outage - 2))
        # The first request for this site: a degraded verdict cached for it would be fresh at the end of the outage.
        # The filter waits up to 10 s for the sidecar before its own 503: give the answer time to come.
        during, d_detail = ctx.state_of(f"http://{host}/", timeout=max(ctx.timeout, 15.0))
        time.sleep(max(0.0, outage - (time.monotonic() - t_down)))
        down = time.monotonic() - t_down
    finally:
        started, ready = start_redis(ctx, wait_ready=True)
    t_back = time.monotonic()
    if not started:
        return FAIL("could not start the Redis container(s) again: start them by hand (docker start); cannot decide")
    if ready == "NOTREADY":
        return FAIL(f"Redis did not answer PING within {REDIS_READY_WAIT_S} s of docker start: look at the Redis "
                    "container; cannot decide")
    ctx.redis_back_at = t_back
    since = "Redis answered again" if ready.startswith("READY") else "docker start (Redis's own answer not read)"
    head = f"during a {down:.0f} s Redis outage {host} was {_r30_word(during, d_detail)}"
    limit = bound + ctx.args.over_bound_wait
    first = confirmed = None
    late: tuple[float, str, str] | None = None  # the last refusal: (seconds, site, how)
    last = ""
    while True:
        st, det = ctx.state_of(f"http://{host}/")
        w = time.monotonic() - t_back
        last = f"{host} {_r30_word(st, det)}"
        if st in REFUSED:
            late = (w, host, _r30_word(st, det))
        elif st in PASSED and first is None:
            first = w
        if first is not None:
            # A site never asked before: not one verdict that happened to clear, the sidecar answers again.
            pst, pdet = ctx.state_of(f"http://{post}/")
            w = time.monotonic() - t_back
            if pst in REFUSED:
                late = (w, post, _r30_word(pst, pdet))
            elif st in PASSED and pst in PASSED:
                confirmed = w
                break
            elif st in PASSED:
                last = f"{post} {_r30_word(pst, pdet)}"
        if w >= limit:
            break
        time.sleep(1)
    if late and late[0] > bound:
        if confirmed is not None:
            return FAIL(f"{head}; {late[1]} was still {late[2]} {late[0]:.0f} s after {since}, want at most "
                        f"{bound:.0f} s (both sites let through at {confirmed:.0f} s)")
        return FAIL(f"{head}; {late[1]} was still {late[2]} {late[0]:.0f} s after {since}, want at most {bound:.0f} s")
    if confirmed is not None:
        return PASS(f"{head}; let through {first:.0f} s after {since}, and a new site {post} at {confirmed:.0f} s "
                    f"(bound {bound:.0f} s)")
    seen = f"last refused at {late[0]:.0f} s, " if late else ""
    return FAIL(f"{head}; after {since} no site was both let through and confirmed within {limit:.0f} s "
                f"({seen}last: {last}); cannot decide")


# ----------------------------------------------------------------------------- Wave 3 (W3-T)


def _health_components(ctx: Ctx) -> tuple[list[dict], str]:
    """(components, layout) from GET /api/dashboard/system-health. layout may be ''."""
    auth = ctx.session("admin")
    r = ctx.admin("GET", "/api/dashboard/system-health", auth=auth)
    if r.status != 200 or not isinstance(r.json(), dict):
        raise SetupError(f"system-health got {r.status}; cannot decide")
    body = r.json() or {}
    comps = body.get("components") if isinstance(body.get("components"), list) else []
    layout = str(body.get("layout") or body.get("swg_layout") or "").strip().lower()
    if not layout:
        er = ctx.admin("GET", "/api/edition", auth=auth)
        if er.status == 200 and isinstance(er.json(), dict):
            layout = str((er.json() or {}).get("layout") or "").strip().lower()
    return comps, layout


@check("R31", "top bar says gateway unavailable on Lite", "single-box packs showed Gateway status unavailable and a phantom envoy_b row", "admin")
def r31(ctx):
    comps, layout = _health_components(ctx)
    ids = [str(c.get("id") or "") for c in comps if isinstance(c, dict)]
    if layout in ("lite", "standard", ""):
        if "envoy_b" in ids:
            row = next(c for c in comps if isinstance(c, dict) and c.get("id") == "envoy_b")
            return FAIL(f"system-health includes envoy_b on layout {layout or 'unknown'!r} "
                        f"(status={row.get('status')!r}); want no envoy_b row on single-box packs (F-017)")
        # Top-bar "unavailable" comes from gatewaySyncState → unknown when no countable gateway rows.
        wanted = {"haproxy", "envoy_a"}
        present = [c for c in comps if isinstance(c, dict) and c.get("id") in wanted
                   and str(c.get("status") or "") not in ("not_configured", "not_in_edition")]
        if not present:
            return FAIL(f"system-health has no haproxy/envoy_a row on layout {layout or 'unknown'!r}; "
                        f"top bar would say unavailable; cannot decide")
        unhealthy = [c.get("id") for c in present if c.get("status") not in ("healthy",)]
        if unhealthy:
            return FAIL(f"gateway hop(s) not healthy on Lite/standard ({unhealthy}); top bar would not say in sync; "
                        f"cannot decide that F-017 is closed")
        return PASS(f"layout {layout or 'single'}: no envoy_b row; haproxy and envoy_a present and healthy")
    # HA: envoy_b is expected when the layout has replicas.
    if "envoy_b" not in ids:
        return FAIL("HA layout system-health has no envoy_b row; cannot decide")
    return PASS("HA layout: envoy_b present (single-box F-017 not applicable)")


@check("R32", "Overview says First day after traffic exists", "Overview showed First day / No traffic yet above real allowed and blocked counts", "proxy+admin")
def r32(ctx):
    # Cause at least one allow through the proxy so lifetime totals are non-zero.
    host = ctx.probe_host("firstday")
    ctx.proxy_get(f"http://{host}/")
    auth = ctx.session("admin")
    # hours=0: since-install / lifetime (W3-C2 F-095).
    vr = ctx.admin("GET", "/api/dashboard/verdict-counts?hours=0", auth=auth)
    tr = ctx.admin("GET", "/api/dashboard/traffic-summary?hours=0", auth=auth)
    if vr.status != 200 or tr.status != 200:
        return FAIL(f"lifetime totals got verdict-counts {vr.status}, traffic-summary {tr.status}; cannot decide")
    vj, tj = vr.json() or {}, tr.json() or {}
    if not isinstance(vj, dict) or not isinstance(tj, dict):
        return FAIL("lifetime totals were not JSON objects; cannot decide")
    lifetime = int(vj.get("allow") or 0) + int(vj.get("block") or 0) + int(vj.get("rbi") or 0)
    total_req = int(tj.get("total_requests") or 0)
    # Browser: Overview must not show the First-day copy once traffic exists (this host just probed).
    if not ctx.browser_cmd:
        raise NeedsInput("--browser")
    res = ctx.browser(ctx.fresh_session("admin"), [
        {"op": "goto", "path": "/"},
        {"op": "text"},
    ])
    if len(res) != 2 or not res[0].get("ok") or _on_login(res[0]):
        why = "sent to sign-in" if res and _on_login(res[0]) else redact(str((res[0] if res else {}).get("error")), 80)
        return FAIL(f"Overview did not open ({why}); cannot decide")
    text = str(res[1].get("text") or "")
    if re.search(r"First day", text, re.I):
        return FAIL(f"Overview still says First day after traffic "
                    f"(lifetime verdict={lifetime}, total_requests={total_req}) (F-095)")
    if lifetime == 0 and total_req == 0:
        return FAIL(f"Overview has no First day text, but lifetime totals are still zero after a proxy probe; "
                    f"cannot decide the Overview is honest about traffic")
    return PASS(f"Overview has no First day with lifetime verdict={lifetime}, total_requests={total_req}")


# Write actions the Wave 1 auditor persona was offered and then refused (F-101).
AUDITOR_WRITE_PROBES = (
    ("POST", "/admin/notifications/inbox/regress-fake/ack", {}),
    ("POST", "/admin/blocklist/add", {"domain": "auditor-must-not-add.example"}),
    ("POST", "/admin/classify/test", {"url": "https://example.com/"}),
    ("POST", "/api/backup/create", {}),
)

# Console write controls for those APIs: click each, or prove absent (review P3 / F-101).
# A load-time "Insufficient permissions" string alone is not enough.
AUDITOR_WRITE_CONTROLS = (
    ("/alerts", r"^(acknowledge|mark reviewed)$", "Acknowledge/Mark reviewed"),
    ("/rules", r"^add a rule$", "Add a rule"),
    ("/rules", r"^import (a )?list$", "Import a list"),
    ("/test-site", r"^test( the)? site( again)?$", "Test site"),
    ("/backup", r"^create( a)?( policy)? backup$", "Create policy backup"),
)


@check("R33", "auditor is offered actions the server refuses", "read-only role saw buttons that then answered Insufficient permissions", "admin+browser")
def r33(ctx):
    """Click each refused write control, or assert it is absent (F-101 / review P3).

    Must not PASS on page text alone: a write control offered and only refused after the click
    (or a text claim of refusal with no control to click) is FAIL.
    """
    if not ctx.browser_cmd:
        raise NeedsInput("--browser")
    auth = ctx.fresh_session("auditor")
    # API half: record which writes the server refuses (expected for a read-only role).
    refused = []
    for method, path, body in AUDITOR_WRITE_PROBES:
        r = ctx.admin(method, path, body, auth=auth)
        if r.status == 403:
            refused.append(f"{method} {path}")

    steps = []
    meta = []  # (label, page, goto_i, click_i, text_i)
    for page, name, label in AUDITOR_WRITE_CONTROLS:
        gi = len(steps)
        steps.append({"op": "goto", "path": page})
        steps.append({"op": "click", "name": name})
        steps.append({"op": "text"})
        meta.append((label, page, gi, gi + 1, gi + 2))
    # Leftover refusal copy on a page with no write control in the list above.
    health_i = len(steps)
    steps.append({"op": "goto", "path": "/health"})
    steps.append({"op": "text"})

    res = ctx.browser(auth, steps, roles=["auditor"])
    if len(res) != len(steps):
        return FAIL(f"the browser hook answered {len(res)} of {len(steps)} steps; cannot decide")

    bad = []
    absent = []
    for label, page, gi, ci, ti in meta:
        goto, click, text_st = res[gi], res[ci], res[ti]
        body = str(text_st.get("text") or "")
        # Page unreachable / bounced to sign-in: that write surface is not offered.
        if not goto.get("ok") or _on_login(goto):
            absent.append(f"{label}@{page} (page closed)")
            continue
        if click.get("ok"):
            if re.search(r"Insufficient permissions", body, re.I):
                bad.append(f"{label} on {page} was offered then refused with Insufficient permissions")
            else:
                bad.append(f"{label} on {page} was offered to the auditor "
                           f"(server refuses the matching write; want the control absent)")
        else:
            # Control absent — honest. Text must not claim a refusal we did not click.
            if re.search(r"Insufficient permissions", body, re.I):
                bad.append(f"{page} claims Insufficient permissions without an offered write control "
                           f"to click (text alone is not proof; F-101)")
            else:
                absent.append(label)

    hg, ht = res[health_i], res[health_i + 1]
    if hg.get("ok") and not _on_login(hg):
        health_text = str(ht.get("text") or "")
        if re.search(r"Insufficient permissions", health_text, re.I):
            bad.append("/health claims Insufficient permissions without an offered write control "
                       "to click (text alone is not proof; F-101)")

    if bad:
        return FAIL("; ".join(bad) + f"; server also refused {len(refused)} write(s) "
                    f"({', '.join(refused) or 'none'}); want no offered action the server refuses (F-101)")
    return PASS(f"auditor write controls absent ({', '.join(absent) or 'none'}); "
                f"no Insufficient permissions without a click; "
                f"server refuses {len(refused)} write probes as expected")

@check("R34", "Test a site always answers allow", "Test a site returned a fixed allow for every URL, including block-list domains", "admin")
def r34(ctx):
    host = ctx.probe_host("testsite")
    ctx.add_block(host)
    auth = ctx.session("policy_editor")
    r = ctx.admin("POST", "/admin/classify/test", {"url": f"https://{host}/"}, auth=auth)
    if r.status == 403:
        return FAIL(f"policy_editor POST /admin/classify/test got 403; cannot decide")
    if r.status != 200 or not isinstance(r.json(), dict):
        return FAIL(f"POST /admin/classify/test got {r.status}; cannot decide")
    body = r.json() or {}
    verdict = str(body.get("verdict") or "").lower()
    decided = str(body.get("decided_by") or "")
    reason = str(body.get("reason") or "")
    if decided == "internal_canary" or reason == "internal_canary":
        return FAIL(f"Test a site answered the always-allow canary (verdict={verdict!r}) for block-list "
                    f"host {host}; want block (F-105)")
    if verdict != "block":
        return FAIL(f"Test a site on block-list host {host} answered verdict={verdict!r} "
                    f"decided_by={decided!r}; want block (F-105)")
    return PASS(f"Test a site on {host} answered block (decided_by={decided or 'n/a'})")


@check("R35", "auditor cannot verify the admin trail", "console claimed Tamper-evident but the auditor had no verify call", "admin")
def r35(ctx):
    auth = ctx.session("auditor")
    r = ctx.admin("GET", "/admin/audit/verify", auth=auth)
    if r.status == 403:
        return FAIL(f"auditor GET /admin/audit/verify got 403; want 200 so the auditor can run verify (F-098)")
    if r.status != 200 or not isinstance(r.json(), dict):
        return FAIL(f"auditor GET /admin/audit/verify got {r.status}; cannot decide")
    body = r.json() or {}
    if "ok" not in body:
        return FAIL(f"verify answer has no ok field ({redact(r.text, 80)}); cannot decide")
    return PASS(f"auditor verify answered 200 (ok={body.get('ok')!r})")


def _r36_when_no_running_dlp(ctx) -> Result:
    """No RUNNING dlp-engine: decide from any-state container + product module status.

    PASS only when ``modules.dlp`` is off / not_in_layout / not_licensed (auditor
    GET /admin/effective-config). Never PASS on a read failure (founder-approved 2026-12-12).
    """
    # 1) Any dlp-engine container in any state (docker ps -a, compose service label).
    # Require DOCKER_RC=0 (as R14): ctx.box merges stderr, so an empty/failed read must not
    # continue toward PASS, and error lines must not be parsed as containers.
    out, _ = ctx.box(
        "R36A",
        "docker ps -a --format '{{.ID}} {{.State}} {{.Label \"com.docker.compose.service\"}}'; "
        "echo DOCKER_RC=$?",
    )
    if not any(x.strip() == "DOCKER_RC=0" for x in out):
        return FAIL(
            "no running dlp-engine container; docker ps -a could not be read; cannot decide"
        )
    present: list[tuple[str, str]] = []
    for x in out:
        line = x.strip()
        if not line or line.startswith("DOCKER_RC="):
            continue
        # Well-formed docker --format row: ID STATE SERVICE (stderr never matches).
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "dlp-engine":
            present.append((parts[0], parts[1]))
    if present:
        return FAIL(f"dlp-engine container present but not running ({present[0][1]})")

    # 2) Product module status (profile-gated compose config --services is empty on Lite).
    try:
        auth = ctx.session("auditor")
        r = ctx.admin("GET", "/admin/effective-config", auth=auth)
    except (ProbeError, SetupError) as e:
        return FAIL(
            f"no running dlp-engine container; auditor GET /admin/effective-config "
            f"failed ({e}); cannot decide"
        )
    if r.status != 200:
        return FAIL(
            f"no running dlp-engine container; auditor GET /admin/effective-config "
            f"got {r.status}; cannot decide"
        )
    body = r.json()
    if not isinstance(body, dict):
        return FAIL(
            "no running dlp-engine container; effective-config JSON unparsable; cannot decide"
        )
    if body.get("registry_state") != "ok":
        return FAIL(
            f"no running dlp-engine container; effective-config registry_state="
            f"{body.get('registry_state')!r}; cannot decide"
        )
    modules = body.get("modules")
    if not isinstance(modules, dict) or "dlp" not in modules:
        return FAIL(
            "no running dlp-engine container; effective-config has no modules.dlp; cannot decide"
        )
    dlp = modules.get("dlp")
    if not isinstance(dlp, dict):
        return FAIL(
            "no running dlp-engine container; effective-config modules.dlp unparsable; cannot decide"
        )
    state = str(dlp.get("state") or "")
    reason = str(dlp.get("reason") or "")
    if state in ("on", "preview"):
        return FAIL(f"dlp module is {state} but no dlp-engine is running")
    if state in ("off", "not_in_layout", "not_licensed"):
        return PASS(
            f"dlp-engine is not part of this edition (module dlp {state}, {reason}); "
            f"no dlp-engine container"
        )
    return FAIL(
        f"no running dlp-engine container; effective-config modules.dlp.state={state!r}; "
        f"cannot decide"
    )


@check("R36", "dlp-engine still holds the five sensitive keys", "Community dlp-engine environment carried the shared rotator/trail/AI/Keycloak/Mongo keys", "box")
def r36(ctx):
    if not ctx.on_box:
        raise NeedsBox()
    keys = " ".join(F131_KEYS)
    script = (
        "ids=$(docker ps --format '{{.ID}} {{.Label \"com.docker.compose.service\"}}' | "
        "awk '$2 == \"dlp-engine\" {print $1}'); "
        "[ -n \"$ids\" ] || { echo NODLP; exit 4; }; "
        f"for id in $ids; do echo CID $id; for k in {keys}; do "
        "docker exec $id sh -c \"printenv $k >/dev/null 2>&1 && echo HIT $k || echo MISS $k\"; "
        "done; done"
    )
    out, _ = ctx.box("R36", script)
    if any(x.strip() == "NODLP" for x in out):
        return _r36_when_no_running_dlp(ctx)
    hits = [x.split()[1] for x in out if x.startswith("HIT ")]
    if hits:
        return FAIL(f"dlp-engine environment holds {', '.join(hits)}; want none of the five keys (F-131)")
    misses = [x.split()[1] for x in out if x.startswith("MISS ")]
    if len(misses) < len(F131_KEYS):
        return FAIL(f"dlp-engine probe incomplete (miss lines={len(misses)}); cannot decide")
    return PASS(f"dlp-engine environment holds none of the five keys ({', '.join(F131_KEYS)})")


def _r37_probe_script(sid: str, host: str) -> str:
    """On-box probe for R37 (F-018). Reads the session's locked Firefox proxy; direct egress must fail."""
    # Proxy value comes from the session's own policies.json (same HTTPProxy Firefox is locked to).
    return (
        f"cid=$(docker ps --format '{{{{.ID}}}} {{{{.Names}}}}' | awk -v s={shlex.quote(sid)} "
        "'index($0,s){print $1; exit}'); "
        "[ -n \"$cid\" ] || { echo NOSESSION; exit 4; }; "
        "proxy=$(docker exec $cid sh -c "
        "'f=/usr/lib/firefox/distribution/policies.json; "
        "[ -f \"$f\" ] || f=/etc/firefox/policies/policies.json; "
        "grep -o \"\\\"HTTPProxy\\\"[[:space:]]*:[[:space:]]*\\\"[^\\\"]*\\\"\" \"$f\" 2>/dev/null | head -1 | "
        "sed \"s/.*\\\"\\([^\\\"]*\\)\\\"$/\\1/\"'); "
        "[ -n \"$proxy\" ] || { echo NOPROXY; exit 4; }; "
        "echo PROXY $proxy; "
        f"dcode=$(docker exec $cid sh -c 'curl -s -o /dev/null -w \"%{{http_code}}\" --max-time 5 "
        f"--noproxy \"*\" http://{host}/ || echo 000'); "
        "echo DIRECT $dcode; "
        f"code=$(docker exec $cid sh -c \"curl -x http://$proxy -s -o /tmp/r37.body -w '%{{http_code}}' "
        f"--max-time 5 http://{host}/ || echo 000\"); "
        "echo CODE $code; docker exec $cid head -c 200 /tmp/r37.body 2>/dev/null; echo; "
        "docker exec $cid sh -c 'grep -o \"<title>[^<]*</title>\" /tmp/r37.body | head -1'; "
        "docker exec $cid rm -f /tmp/r37.body"
    )


def _decide_r37(*, sid: str, host: str, box_out: list[str]) -> Result:
    """PASS/FAIL thresholds for R37 unchanged; adds stricter cannot-decide / direct-egress guards."""
    if any("NOSESSION" in x for x in box_out):
        return FAIL(f"no container matching session {sid}; cannot decide")
    joined = "\n".join(box_out)
    if "NOPROXY" in joined:
        return FAIL(f"session {sid}: could not read locked Firefox HTTPProxy from policies.json; cannot decide")
    dm = re.search(r"DIRECT (\d+)", joined)
    if dm is None:
        return FAIL(f"session {sid}: direct-egress probe missing; cannot decide")
    dcode = int(dm.group(1))
    if dcode != 0:
        return FAIL(f"session has direct egress (F-018)")
    code_m = re.search(r"CODE (\d+)", joined)
    code = int(code_m.group(1)) if code_m else 0
    if code == 403 and ("block" in joined.lower() or "Access blocked" in joined or "blocked" in joined.lower()):
        return PASS(f"session {sid}: blocked host {host} answered 403 block page inside the session")
    if code in (200, 301, 302) or (code and code < 400 and "block" not in joined.lower()):
        return FAIL(f"session {sid}: blocked host {host} answered {code} without a block page inside the session (F-018)")
    return FAIL(f"session {sid}: could not tell whether {host} was blocked inside the session "
                f"(code={code}); cannot decide")


def _end_rbi_sessions(ctx, sids, auth) -> None:
    """DELETE every created remote-browser session; ignore ProbeError so cleanup cannot mask the result."""
    for sid in sids:
        if not sid:
            continue
        try:
            ctx.admin("DELETE", f"/admin/rbi/sessions/{urllib.parse.quote(sid)}", auth=auth)
        except ProbeError:
            pass


@check("R37", "blocked site inside a remote-browser session is not filtered", "remote-browser sessions browsed directly; a blocked site did not show the block page", "admin+box")
def r37(ctx):
    """Q1 accepted: a blocked site opened inside a session must show the gateway block page (F-018)."""
    if not ctx.on_box:
        raise NeedsBox()
    host = ctx.probe_host("rbi-block")
    ctx.add_block(host)
    sup = ctx.super_session()
    r = ctx.admin("POST", "/admin/rbi/sessions", {"url": f"https://{host}/", "duration_minutes": 10}, auth=sup)
    if r.status in (404, 501, 503):
        return FAIL(f"POST /admin/rbi/sessions got {r.status}; remote browser unavailable; cannot decide")
    if r.status not in (200, 201) or not isinstance(r.json(), dict):
        return FAIL(f"POST /admin/rbi/sessions got {r.status}; cannot decide")
    body = r.json() or {}
    sid = str(body.get("kasm_id") or body.get("rbi_session_id") or body.get("id") or "")
    if not sid:
        return FAIL(f"session create returned no id ({redact(r.text, 80)}); cannot decide")
    sids = [sid]
    try:
        out, _ = ctx.box("R37", _r37_probe_script(sid, host), timeout=max(ctx.args.box_timeout, 90))
        return _decide_r37(sid=sid, host=host, box_out=out)
    finally:
        _end_rbi_sessions(ctx, sids, sup)


def _r38_probe_script(sid_a: str, sid_b: str) -> str:
    """On-box probe for R38 (F-046). Peer IP must come from goblin-sessions only."""
    return (
        f"a={shlex.quote(sid_a)}; b={shlex.quote(sid_b)}; "
        "[ \"$a\" = \"$b\" ] && { echo SAMEID; exit 4; }; "
        "ca=$(docker ps --format '{{.ID}} {{.Names}}' | awk -v s=\"$a\" 'index($0,s){print $1; exit}'); "
        "cb=$(docker ps --format '{{.ID}} {{.Names}}' | awk -v s=\"$b\" 'index($0,s){print $1; exit}'); "
        "[ -n \"$ca\" ] && [ -n \"$cb\" ] || { echo NOSESSION; exit 4; }; "
        "[ \"$ca\" = \"$cb\" ] && { echo SAMECID; exit 4; }; "
        "ip=$(docker inspect -f '{{(index .NetworkSettings.Networks \"goblin-sessions\").IPAddress}}' $cb); "
        "[ -n \"$ip\" ] || { echo NOIP; exit 4; }; "
        "code=$(docker exec $ca sh -c \"curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://$ip:8080/ || echo 000\"); "
        "echo PEER $ip CODE $code"
    )


def _r38_equal_ids_or_containers(*, sid_a: str, sid_b: str, box_out: list[str] | None = None) -> Result | None:
    """Stricter cannot-decide: equal session ids, or same container id from the probe."""
    if sid_a and sid_b and sid_a == sid_b:
        return FAIL(f"session ids are equal ({sid_a}); cannot decide")
    joined = "\n".join(box_out or [])
    if "SAMECID" in joined or "SAMEID" in joined:
        return FAIL(f"both sessions resolved to the same container ({redact(joined, 80)}); cannot decide")
    return None


def _decide_r38(*, sid_a: str, sid_b: str, box_out: list[str]) -> Result:
    """PASS/FAIL thresholds for R38 unchanged; equal ids / same container → cannot decide."""
    guard = _r38_equal_ids_or_containers(sid_a=sid_a, sid_b=sid_b, box_out=box_out)
    if guard is not None:
        return guard
    joined = "\n".join(box_out)
    if "NOSESSION" in joined or "NOIP" in joined:
        return FAIL(f"could not resolve both session containers ({redact(joined, 80)}); cannot decide")
    m = re.search(r"PEER (\S+) CODE (\d+)", joined)
    if not m:
        return FAIL(f"no peer probe result ({redact(joined, 80)}); cannot decide")
    code = int(m.group(2))
    if code == 0 or code >= 500:
        # No route / timeout / refused: session-to-session blocked.
        return PASS(f"session-to-session to {m.group(1)} refused or unreachable (code {code})")
    if 200 <= code < 500:
        return FAIL(f"session-to-session to {m.group(1)} answered {code}; want refused (F-046)")
    return FAIL(f"session-to-session code {code}; cannot decide")


@check("R38", "remote-browser sessions can reach each other", "session bridge allowed container-to-container traffic", "admin+box")
def r38(ctx):
    """Q1 accepted: two sessions must not reach each other on the session bridge (F-046)."""
    if not ctx.on_box:
        raise NeedsBox()
    # Two different admin identities so per-user cap 1 cannot collapse the probe into one session.
    sup = ctx.super_session()
    uname, pw = f"regress-r38-{ctx.token}", gen_password()
    cr = ctx.admin("POST", "/admin/users", {"username": uname, "password": pw, "roles": ["admin"]}, auth=sup)
    if cr.status not in (200, 201):
        return FAIL(f"could not create the second admin for R38: got {cr.status} {redact(cr.text, 60)}; cannot decide")
    ctx.cleanup_users.append(uname)
    # New-install two-step: enrol this ephemeral admin under a throwaway credentials key.
    r38_totp = f"R38_ADMIN_{ctx.token}_TOTP"
    st, other = ctx.login(uname, pw, r38_totp)
    if st != 200 or not other:
        hint = f" ({ctx.login_hint})" if ctx.login_hint else ""
        return FAIL(f"login as the second R38 admin got {st}{hint}; cannot decide")
    # Account is deleted in cleanup; do not leave its enrolment in the run NOTE / credentials file.
    while r38_totp in ctx.enrolled:
        ctx.enrolled.remove(r38_totp)
    if ctx.creds.get(r38_totp):
        ctx.creds.set(r38_totp, "")
    rec_key = recovery_codes_key(r38_totp)
    if ctx.creds.get(rec_key):
        ctx.creds.set(rec_key, "")
    hosts = [ctx.probe_host("rbi-a"), ctx.probe_host("rbi-b")]
    auths = [sup, other]
    sids = []
    try:
        for h, auth in zip(hosts, auths):
            r = ctx.admin("POST", "/admin/rbi/sessions", {"url": f"https://{h}/", "duration_minutes": 10}, auth=auth)
            if r.status in (404, 501, 503):
                return FAIL(f"POST /admin/rbi/sessions got {r.status}; remote browser unavailable; cannot decide")
            if r.status not in (200, 201) or not isinstance(r.json(), dict):
                return FAIL(f"POST /admin/rbi/sessions got {r.status}; cannot decide")
            sid = str((r.json() or {}).get("kasm_id") or (r.json() or {}).get("rbi_session_id") or "")
            if not sid:
                return FAIL("session create returned no id; cannot decide")
            sids.append(sid)
        early = _r38_equal_ids_or_containers(sid_a=sids[0], sid_b=sids[1])
        if early is not None:
            return early
        out, _ = ctx.box("R38", _r38_probe_script(sids[0], sids[1]), timeout=max(ctx.args.box_timeout, 120))
        return _decide_r38(sid_a=sids[0], sid_b=sids[1], box_out=out)
    finally:
        _end_rbi_sessions(ctx, sids, sup)


@check("R39", "a second risky site reuses the wrong session address", "a reused remote-browser session ignored the new address", "admin")
def r39(ctx):
    sup = ctx.super_session()
    h1, h2 = ctx.probe_host("rbi-one"), ctx.probe_host("rbi-two")
    sids = []
    try:
        r1 = ctx.admin("POST", "/admin/rbi/sessions", {"url": f"https://{h1}/", "duration_minutes": 10}, auth=sup)
        if r1.status in (404, 501, 503):
            return FAIL(f"POST /admin/rbi/sessions got {r1.status}; remote browser unavailable; cannot decide")
        if r1.status not in (200, 201) or not isinstance(r1.json(), dict):
            return FAIL(f"first session create got {r1.status}; cannot decide")
        b1 = r1.json() or {}
        id1 = str(b1.get("kasm_id") or b1.get("rbi_session_id") or "")
        if id1:
            sids.append(id1)
        r2 = ctx.admin("POST", "/admin/rbi/sessions", {"url": f"https://{h2}/", "duration_minutes": 10}, auth=sup)
        if r2.status not in (200, 201) or not isinstance(r2.json(), dict):
            return FAIL(f"second session create got {r2.status}; cannot decide")
        b2 = r2.json() or {}
        t1 = str(b1.get("target_url") or b1.get("url") or "")
        t2 = str(b2.get("target_url") or b2.get("url") or "")
        id2 = str(b2.get("kasm_id") or b2.get("rbi_session_id") or "")
        if id2:
            sids.append(id2)
        if h2 not in t2 and h2 not in str(b2):
            return FAIL(f"second session does not name {h2} (target_url={t2!r}); reused the first address (F-048)")
        if id1 and id2 and id1 == id2 and h1 in t2 and h2 not in t2:
            return FAIL(f"second launch reused session {id1} still aimed at {h1}; want {h2} (F-048)")
        return PASS(f"second risky site session names {h2} (id {id2 or 'n/a'})")
    finally:
        _end_rbi_sessions(ctx, sids, sup)


@check("R40", "POST /appeal on an allowed site is taken by the appliance", "Envoy /appeal routes matched every host so an allowed site's own /appeal never reached the site", "proxy")
def r40(ctx):
    # Make the probe host allowed through the product's allow list (edition-proof baseline), then
    # POST /appeal must not get the appliance's appeal/block answer. Predicate unchanged.
    host = ctx.probe_host("appeal-ok")
    ctx.add_allow(host)
    try:
        state, _detail = ctx.state_of(f"http://{host}/")
        if state not in PASSED:
            return FAIL("no allowed baseline on this edition; cannot decide")
        url = f"http://{host}/appeal"
        body = urllib.parse.urlencode({
            "url": f"http://{host}/",
            "appeal_token": "regress-not-a-token",
            "csrf_token": "regress",
            "reason": "audit regression R40",
        }).encode()
        r = ctx.proxy_request("POST", url, {"Content-Type": "application/x-www-form-urlencoded",
                                            "Origin": f"http://{host}"}, body=body)
        # Appliance appeal service: 401/403/422 with appeal wording, or the thank-you page.
        text = (r.text or "").lower()
        appliance = (
            "appeal" in text and r.status in (200, 401, 403, 422, 429)
            and ("thank you" in text or "appeal_token" in text or "csrf" in text or "submit" in text
                 or "invalid" in text or "review" in text)
        )
        # Envoy no-origin / DNS failure for a never-resolvable .example host is the honest "reached the site path".
        site_path = r.status in (502, 503) or "dns" in text or "no healthy upstream" in text or "upstream connect" in text
        if appliance and not site_path:
            return FAIL(f"POST {url} got {r.status} from the appliance appeal path; "
                        f"want the request to reach the allowed site (F-164)")
        if site_path or (UPSTREAM_HEADER in r.headers):
            return PASS(f"POST {url} reached the site path (status {r.status}"
                        f"{', upstream' if UPSTREAM_HEADER in r.headers else ''})")
        # A plain 404 from upstream is also "reached the site".
        if r.status == 404 and UPSTREAM_HEADER in r.headers:
            return PASS(f"POST {url} reached the site (404 with upstream header)")
        return FAIL(f"POST {url} got {r.status} ({redact(r.text, 60)!r}); cannot decide whether the appliance took /appeal")
    finally:
        try:
            ctx.remove_allow(host)
        except (ProbeError, SetupError):
            pass  # cleanup_wave2 removes leftover extra_allows


@check("R41", "block or unblock on plain HTTP exceeds 60 s", "Wave 2 proof observation: measure block and unblock times against the 60 s bound", "proxy+admin")
def r41(ctx):
    bound = ctx.args.policy_bound
    # Baseline must be allow under this edition (Lite fabricated default_allow, or a stub-mapped
    # well-known host when Community AI warns *.example). Same premise as R28 (DIAG 12 §2 / pf27).
    picked = ctx.pick_allowed_baseline_hosts(["timing"])
    if isinstance(picked, str):
        return FAIL(picked)
    host = picked[0]
    url = f"http://{host}/"
    t0 = time.monotonic()
    ctx.add_block(host)
    ctx.wait_blocked(url)
    block_s = time.monotonic() - t0
    t1 = time.monotonic()
    st = ctx.remove_block(host)
    if st != 200:
        return FAIL(f"block-list remove got {st}; cannot decide")
    limit = bound + ctx.args.over_bound_wait
    while True:
        state, detail = ctx.state_of(url)
        waited = time.monotonic() - t1
        if state in PASSED:
            unblock_s = waited
            break
        if waited >= limit:
            return FAIL(f"unblock of {host} still not let through after {waited:.0f} s ({detail}); "
                        f"block took {block_s:.0f} s; want at most {bound:.0f} s (plain HTTP)")
        time.sleep(1)
    bad = []
    if block_s > bound:
        bad.append(f"block took {block_s:.0f} s")
    if unblock_s > bound:
        bad.append(f"unblock took {unblock_s:.0f} s")
    if bad:
        return FAIL(f"{'; '.join(bad)}, want at most {bound:.0f} s each (plain HTTP)")
    return PASS(f"block {block_s:.0f} s, unblock {unblock_s:.0f} s (bound {bound:.0f} s)")


# R30 stops Redis for a moment: it runs last, so no other check works on a recovering box.
ORDER = ["R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08", "R15", "R09", "R10", "R11", "R12", "R13", "R14",
         "R16", "R17", "R18", "R19", "R20", "R21", "R22", "R23", "R24", "R25", "R26", "R27", "R28", "R29",
         "R31", "R32", "R33", "R34", "R35", "R36", "R37", "R38", "R39", "R40", "R41", "R30"]


# ----------------------------------------------------------------------------- main


def verify_unblocked(ctx: Ctx) -> list[str]:
    """After the removal, poll GET / until the proxy no longer blocks the host (up to --cleanup-wait).

    A host still blocked is a product finding about stale verdicts, not a failure of this run: one
    NOTE line with the measured time. Lines starting "NOTE " are printed as is.
    """
    t0 = time.monotonic()
    last = ""
    while True:
        waited = time.monotonic() - t0
        try:
            g = ctx.proxy_get(f"http://{ctx.block_host}/")
            if not (g.status == 403 and UPSTREAM_HEADER not in g.headers):
                return [f"{ctx.block_host} reachable again through the proxy {waited:.0f} s after removal (got {g.status})"]
            last = "blocked"
        except ProbeError as e:
            last = str(e)
        if waited >= ctx.args.cleanup_wait:
            if last == "blocked":
                return [f"NOTE cleanup: {ctx.block_host} still blocked {waited:.0f} s after removal"]
            return [f"NOTE cleanup: {ctx.block_host} not confirmed reachable {waited:.0f} s after removal ({last})"]
        time.sleep(2)


def restart_redis(ctx: Ctx) -> list[str]:
    """Start whatever R30 may have left stopped. First step of the cleanup: nothing signs in without Redis."""
    if not ctx.redis_stopped:
        return []
    ids = " ".join(ctx.redis_stopped)
    try:
        started, _ = start_redis(ctx)
    except (ProbeError, NeedsBox) as e:
        return [f"NOTE cleanup: Redis container(s) {ids} not started ({e}): run docker start {ids} on the box by hand"]
    if not started:
        return [f"NOTE cleanup: Redis container(s) {ids} did not start: run docker start {ids} on the box by hand"]
    if ctx.redis_back_at is None:
        ctx.redis_back_at = time.monotonic()
    return ["Redis container(s) started again"]


def wait_signin(ctx: Ctx) -> list[str]:
    """After R30: sign in as the Setup superadmin, retrying a 503 or no answer for up to --signin-wait s.

    While the sidecar's Redis breaker is still open the sign-in fails closed with 503 (sidecar/app/routers/auth.py
    _throttle_before). Says how long it took after Redis was back, or that it never worked.
    """
    back = ctx.redis_back_at if ctx.redis_back_at is not None else time.monotonic()
    deadline = time.monotonic() + ctx.args.signin_wait
    tries, first_err = 0, ""
    while True:
        ctx.sessions.pop("superadmin", None)
        ctx.super_error = ""
        tries += 1
        try:
            ctx.super_session()
            w = time.monotonic() - back
            if tries == 1:
                return [f"superadmin sign-in worked {w:.0f} s after Redis was back (first try)"]
            return [f"superadmin sign-in worked again {w:.0f} s after Redis was back, after {tries - 1} try(s) that got {first_err}"]
        except SetupError as e:
            if ctx.last_login_status not in (503, -1):
                return [f"NOTE cleanup: superadmin sign-in after the Redis outage: {e}"]
            first_err = first_err or ("503" if ctx.last_login_status == 503 else "no answer") + (
                f" ({ctx.login_hint})" if ctx.login_hint else "")
        if time.monotonic() >= deadline:
            w = time.monotonic() - back
            ctx.super_error = f"superadmin sign-in still got {first_err} {w:.0f} s after Redis was back"
            return [f"NOTE cleanup: superadmin sign-in still got {first_err} {w:.0f} s after Redis was back "
                    f"({tries} tries in {ctx.args.signin_wait:.0f} s): the steps below that need it are not done"]
        time.sleep(3)


def cleanup(ctx: Ctx) -> list[str]:
    notes = restart_redis(ctx)
    if ctx.redis_touched and not ctx.redis_stopped:
        notes.extend(wait_signin(ctx))
    leftovers: list[str] = []
    try:
        # A superadmin session that ended meanwhile (an account change, a Redis restart) is signed in again.
        cached = ctx.sessions.get("superadmin")
        if cached and ctx.admin("GET", "/admin/auth-check", auth=cached).status in (401, 403):
            ctx.sessions.pop("superadmin", None)
            ctx.super_error = ""
        if ctx.block_preexisting:
            notes.append(
                f"NOTE {ctx.block_host} was already on the block list before this run "
                f"(not an entry this harness left); R07/R08/R15 were not tested on a newly blocked host; left in place"
            )
        if ctx.block_added:
            r = admin_write_retry(ctx, "POST", "/admin/blocklist/remove", {"domain": ctx.block_host})
            if r.status == 200:
                forget_owned_block(ctx, ctx.block_host)
                notes.append(f"block-list entry removed ({r.status})")
                notes.extend(verify_unblocked(ctx))
            else:
                leftovers.append(ctx.block_host)
                remember_owned_block(ctx, ctx.block_host)
                owned_path = owned_blocks_path(ctx)
                where = str(owned_path) if owned_path is not None else "the owned-blocks file"
                notes.append(
                    f"NOTE cleanup: leftover block-list entry {ctx.block_host} "
                    f"(remove got {r.status} after retries): remove it from the block list by hand, "
                    f"then delete its line from {where}"
                )
        for u in list(ctx.cleanup_users):
            r = admin_write_retry(ctx, "DELETE", f"/admin/users/{urllib.parse.quote(u)}", None)
            if r.status == 200:
                notes.append(f"test user {u} removed ({r.status})")
            else:
                notes.append(f"NOTE cleanup: delete of {u} got {r.status} after retries: remove it by hand")
    except (ProbeError, SetupError) as e:
        notes.append(f"cleanup incomplete: {e} (block host {ctx.block_host if ctx.block_added else '-'}, users {ctx.cleanup_users})")
    wave2 = cleanup_wave2(ctx)
    notes.extend(wave2)
    # Extra-block leftovers that cleanup_wave2 could not remove are already remembered via remove_block.
    still = [h for h in load_owned_blocks(ctx) if h not in leftovers]
    leftovers.extend(still)
    if leftovers:
        # Deduplicate while keeping order.
        seen: set[str] = set()
        named = []
        for h in leftovers:
            if h not in seen:
                seen.add(h)
                named.append(h)
        if named and not any("leftover block-list entry" in n for n in notes):
            notes.append(f"NOTE cleanup: leftover block-list entries this run could not remove: {', '.join(named)}")
    return notes


def cleanup_wave2(ctx: Ctx) -> list[str]:
    """Put back what the Wave 2 checks changed. Each step on its own: one failure must not hide the others."""
    notes: list[str] = []

    def step(what: str, fn) -> None:
        try:
            msg = fn()
            if msg:
                notes.append(msg)
        except (ProbeError, SetupError, NeedsBox) as e:
            notes.append(f"{what} not done: {e}: do it by hand")

    if ctx.heal_backup:
        def heal() -> str:
            # Restore is not idempotent: send once. A 5xx is a NOTE (do not retry via admin_write_retry).
            r = ctx.admin(
                "POST",
                "/api/backup/restore",
                {"filename": ctx.heal_backup, "confirm": True},
                auth=ctx.super_session(),
            )
            return f"lists put back from {ctx.heal_backup} ({r.status})" if r.status == 200 else f"NOTE cleanup: restore of {ctx.heal_backup} got {r.status}: restore it by hand"
        step(f"restore of {ctx.heal_backup}", heal)
    for h in list(ctx.extra_blocks):
        def _rm_block(h=h) -> str:
            st = ctx.remove_block(h, retry=True)
            if st == 200:
                return ""
            remember_owned_block(ctx, h)
            owned_path = owned_blocks_path(ctx)
            where = str(owned_path) if owned_path is not None else "the owned-blocks file"
            return (
                f"NOTE cleanup: leftover block-list entry {h} (remove got {st} after retries): "
                f"remove it from the block list by hand, then delete its line from {where}"
            )
        step(f"block-list remove of {h}", _rm_block)
    for h in list(ctx.extra_allows):
        step(f"allow-list remove of {h}", lambda h=h: "" if ctx.remove_allow(h) == 200 else f"allow-list remove of {h} failed: remove it by hand")
    step("port list restore", lambda: _restore_ports(ctx))
    if ctx.crafted_backups and ctx.on_box:
        names = " ".join(f'"$d/{n}"' for n in ctx.crafted_backups if BACKUP_NAME_RX.match(n))

        def rm() -> str:
            out, _ = ctx.box("R27D", SIDECARS + f"for id in $ids; do docker exec $id sh -c '{BACKUP_DIR_SH}; rm -f {names}'; echo \"D $id rc=$?\"; done")
            ok = [x for x in out if re.match(r"^D \S+ rc=0$", x.strip())]
            return "crafted backup file removed" if ok else f"crafted backup file not removed: delete {', '.join(ctx.crafted_backups)} from the backup directory by hand"
        step("delete of the crafted backup file", rm)
    return notes


def build_parser() -> argparse.ArgumentParser:
    env = os.environ.get
    p = argparse.ArgumentParser(description="Audit regression gate for a disposable Amastan test appliance.")
    # No defaults (QA D7): another session's VMs use other forwards on the same host; always name them.
    p.add_argument("--proxy", default=env("AMASTAN_TEST_PROXY"), help="data-plane proxy URL, e.g. http://127.0.0.1:29080 [AMASTAN_TEST_PROXY]")
    p.add_argument("--admin-url", default=env("AMASTAN_ADMIN_URL"), help="Admin UI base, e.g. https://127.0.0.1:19843 [AMASTAN_ADMIN_URL]")
    p.add_argument("--ca-file", default=env("AMASTAN_CA_FILE"), help="appliance certificate/CA to pin [AMASTAN_CA_FILE]")
    p.add_argument("--creds", default=env("AMASTAN_CREDS_FILE"), help="0600 KEY=value credentials file [AMASTAN_CREDS_FILE]")
    p.add_argument("--superadmin-user-key", default=env("AMASTAN_SUPERADMIN_USER_KEY", "ADMIN_USER"))
    p.add_argument("--superadmin-pw-key", default=env("AMASTAN_SUPERADMIN_PW_KEY", "ADMIN_PW"))
    p.add_argument("--on-box", default=env("AMASTAN_ON_BOX"), help="command that runs its last argument as a shell line on the box [AMASTAN_ON_BOX]")
    p.add_argument("--prometheus-url", default=env("AMASTAN_PROMETHEUS_URL"), help="Prometheus on the management address (else probed on box) [AMASTAN_PROMETHEUS_URL]")
    p.add_argument("--data-http-url", default=env("AMASTAN_DATA_HTTP_URL"), help="data-plane plain HTTP :8010 (else probed on box) [AMASTAN_DATA_HTTP_URL]")
    p.add_argument(
        "--block-host",
        default=env("AMASTAN_BLOCK_HOST"),
        help="host to block for R07/R08/R15; must resolve from the box and must not be an "
             "allowed-baseline name in qa_stub_dns_names.txt (default example.com)",
    )
    p.add_argument("--host-from-guest", default=env("AMASTAN_HOST_FROM_GUEST", "10.0.2.2"), help="address the appliance uses to reach this host (R06 banner server; QEMU user-mode: 10.0.2.2)")
    p.add_argument("--banner-target", default=env("AMASTAN_BANNER_TARGET"), help="host:port of an SSH-like server the appliance can reach, instead of the script's own banner server (R06)")
    p.add_argument("--tunnel-wait", type=float, default=float(env("AMASTAN_TUNNEL_WAIT", "5")), help="seconds R06 waits for upstream data after a 2xx to CONNECT")
    p.add_argument("--cleanup-wait", type=float, default=float(env("AMASTAN_CLEANUP_WAIT", "60")), help="seconds to wait for the block host to be reachable after removal")
    p.add_argument("--block-wait", type=float, default=float(env("AMASTAN_BLOCK_WAIT", "90")), help="seconds to wait for the block to apply")
    p.add_argument("--log-wait", type=float, default=float(env("AMASTAN_LOG_WAIT", "30")), help="seconds to wait for Activity rows (R16)")
    p.add_argument("--timeout", type=float, default=float(env("AMASTAN_TIMEOUT", "10")), help="per-request timeout in seconds")
    p.add_argument("--box-timeout", type=float, default=90.0, help="per on-box command timeout in seconds")
    p.add_argument("--browser", default=env("AMASTAN_BROWSER"), help="browser hook for R24/R25, e.g. 'node tests/productization/vm/audit_browser.cjs' [AMASTAN_BROWSER]")
    p.add_argument("--browser-timeout", type=float, default=180.0, help="seconds the browser hook may take per check")
    p.add_argument("--sink-name", default=env("AMASTAN_SINK_NAME"), help="a DNS name the appliance resolves to --host-from-guest (R29) [AMASTAN_SINK_NAME]")
    p.add_argument("--sink-port", type=int, default=int(env("AMASTAN_SINK_PORT", "0")), help="loopback port of R29's counting origin (default: a free one)")
    p.add_argument("--client-address", default=env("AMASTAN_CLIENT_ADDRESS"), help="the address the appliance sees this host as (R25; default --host-from-guest)")
    p.add_argument("--superadmin-totp-key", default=env("AMASTAN_SUPERADMIN_TOTP_KEY", "ADMIN_TOTP_SEED"), help="credentials-file key of the superadmin's TOTP seed")
    p.add_argument("--totp-field", default=env("AMASTAN_TOTP_FIELD", TOTP_FIELD), help="sign-in body field that carries the TOTP code")
    # The bounds are the stated ones. Each result line prints the bound it used, so a changed bound shows in the evidence.
    p.add_argument("--session-bound", type=float, default=SESSION_REVOKE_BOUND_S, help="R22: seconds a deleted account's session may still answer")
    p.add_argument("--unblock-bound", type=float, default=UNBLOCK_BOUND_S, help="R28: seconds a removed block-list entry may stay blocked")
    p.add_argument("--policy-bound", type=float, default=POLICY_APPLY_BOUND_S,
                   help="R41: seconds block and unblock on plain HTTP may each take (Wave 2 proof observation)")
    p.add_argument("--redis-bound", type=float, default=REDIS_BOUND_S, help="R30: seconds a site may stay blocked after Redis is back")
    p.add_argument("--redis-outage", type=float, default=REDIS_OUTAGE_S, help="R30: seconds Redis is stopped")
    p.add_argument("--over-bound-wait", type=float, default=45.0, help="R28/R30/R41: seconds to keep measuring past the bound")
    p.add_argument("--signin-wait", type=float, default=float(env("AMASTAN_SIGNIN_WAIT", str(SIGNIN_WAIT_S))),
                   help="after R30: seconds the cleanup retries a superadmin sign-in that answers 503 [AMASTAN_SIGNIN_WAIT]")
    p.add_argument("--owned-blocks-file", default=env("AMASTAN_OWNED_BLOCKS_FILE", ""),
                   help="file listing block-list hosts this harness added and could not remove (default: <creds>.audit-regress-owned-blocks)")
    p.add_argument("--allow-skip", action="store_true", help="checks that need an input not given report SKIP instead of FAIL")
    p.add_argument("--only", help="comma list of check IDs, e.g. R01,R05")
    p.add_argument("--list", action="store_true", help="list the checks and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    by_id = {c["id"]: c for c in CHECKS}
    if args.list:
        for rid in ORDER:
            c = by_id[rid]
            print(f"{rid}  {c['title']}  [needs {c['needs']}; finding={c['finding'] or 'TBD'}]\n      defect: {c['defect']}")
        return 0
    ids = ORDER
    if args.only:
        want = [x.strip().upper() for x in args.only.split(",") if x.strip()]
        unknown = [x for x in want if x not in by_id]
        if unknown:
            print(f"unknown check id(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        ids = [x for x in ORDER if x in want]
    try:
        if not args.creds:
            raise InputError("--creds (or AMASTAN_CREDS_FILE) is required")
        ctx = Ctx(args, Creds(Path(args.creds)))
    except InputError as e:
        print(f"input error: {e}", file=sys.stderr)
        return 2

    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    # Take the appliance's clock before any probe: R16 only judges Activity rows from this run, and the
    # laptop and VM clocks may differ. Without a Date header R16 fails (cannot bound the rows).
    try:
        ctx.admin("GET", "/config.json")
    except ProbeError:
        pass
    # Owned-blocks flock for the run. Never auto-remove leftovers: a listed host blocks
    # R07/R08/R15/R29 as cannot-decide until the operator clears it by hand.
    try:
        if not acquire_owned_blocks_lock(ctx):
            print(
                "NOTE setup: another run of this harness holds the owned-blocks file (flock); "
                "owned leftovers cannot be cleared by this run; checks that need a newly blocked "
                "host will fail cannot decide if that host is listed",
                flush=True,
            )
    except (ProbeError, SetupError) as e:
        print(f"NOTE setup: owned-blocks flock incomplete: {e}", flush=True)
    try:
        for rid in ids:
            c = by_id[rid]
            try:
                res = c["fn"](ctx)
            except NeedsBox:
                res = Result("SKIP" if args.allow_skip else "FAIL", "needs --on-box (or the matching --*-url) and none was given")
            except NeedsInput as e:
                res = Result("SKIP" if args.allow_skip else "FAIL", f"needs {e.what} and none was given")
            except SetupError as e:
                res = FAIL(f"setup: {e}")
            except ProbeError as e:
                res = FAIL(str(e))
            except Exception as e:  # noqa: BLE001 - a crash in one check must not hide the others
                res = FAIL(f"check crashed: {type(e).__name__}: {str(e)[:100]}")
            ctx.ran.add(rid)
            counts[res.status] += 1
            print(f"{rid} {res.status} {c['title']}: {res.detail}".rstrip(": "), flush=True)
    finally:
        try:
            for n in cleanup(ctx):
                print(n if n.startswith("NOTE ") else f"cleanup: {n}", flush=True)
        finally:
            release_owned_blocks_lock(ctx)
        if ctx.enrolled:
            ctx.notes.append("two-step sign-in: this run enrolled the account(s) of " + ", ".join(ctx.enrolled)
                             + "; the seeds and recovery codes are in the credentials file (values not shown)")
        for n in ctx.notes:
            print(f"NOTE {n}", flush=True)
    summary = f"summary: {counts['PASS']} pass, {counts['FAIL']} fail, {counts['SKIP']} skip of {len(ids)} checks"
    if ctx.block_preexisting:
        summary += (f"; NOTE {ctx.block_host} was already blocked — R07/R08/R15 were not tested on a newly blocked host")
    print(summary)
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())

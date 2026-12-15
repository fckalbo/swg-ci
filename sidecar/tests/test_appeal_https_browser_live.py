"""W2-PF9: an appeal from an inspected HTTPS block page, in a real browser (headless Chromium).

On the proof box (attempt 3) Chromium stopped the block page's form with "The information you're about
to submit is not secure" (an HTTPS page posting to ``http://<data address>/appeal``); after "Send anyway"
the post carried ``Origin: null`` and no ``Referer``, and the sidecar answered 403 "Origin or Referer
required" as raw JSON: no appeal from an HTTPS page ever arrived.

Why: the page's referrer policy was the browser default, ``strict-origin-when-cross-origin``. For a
request from an https page to an http address that policy sends no Referer, and the Origin header
follows it (Fetch, "serializing a request origin"): ``null``. The block page now says
``<meta name="referrer" content="origin">``: the browser sends the blocked site's origin (scheme, host,
port; never the path) as Origin and Referer, which the sidecar already accepts for that appeal token.

Here, on 127.0.0.1 only: a site ``https://blocked.test`` serves the real block page (the real builder,
a real appeal token); ``http://appeal.test`` is the appliance's data address, and hands each post to the
real ``POST /appeal`` route (TestClient) with the headers the browser sent. The browser presses the
form's button and "Send anyway", as a user does. Checked:

- from the HTTPS page: the interstitial is shown, the post carries the site's origin, the appeal is
  stored, the answer is the thank-you page in the block page's language;
- the same page without the referrer policy (the page before this fix): ``Origin: null``, refused, and
  the browser shows a page in the block page's language, not JSON; nothing stored;
- a plain HTTP block page: no interstitial, stored.

Needs node, playwright-core (``AMASTAN_PLAYWRIGHT_PATH``, else ``admin-ui/node_modules``), a full Chromium
(``AMASTAN_CHROMIUM``, else Playwright's under ``~/.cache/ms-playwright``) and openssl. Skipped without
them; with ``AMASTAN_REQUIRE_LIVE=1`` a missing piece is a failure.

W4-T1 hang timeout: FAULTHANDLER_TIMEOUT_SEC=300 (Playwright driver subprocess timeout=240s); dumps
stacks via faulthandler.dump_traceback_later (pytest faulthandler_timeout mechanism) on hang.
"""

from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from sidecar.app import classifier_io
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.block_page_i18n import BLOCK_PAGE_STRINGS, pick_locale
from sidecar.tests import faulthandler_hang as _fh
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_appeals_and_block_html import fake_appeals_store  # noqa: F401 (fixture)
from sidecar.tests.test_logs_api import _patch_lifespan_deps

FAULTHANDLER_TIMEOUT_SEC = 300


@pytest.fixture(autouse=True)
def _w4_t1_faulthandler():
    with _fh.armed(FAULTHANDLER_TIMEOUT_SEC):
        yield

ROOT = Path(__file__).resolve().parents[2]
DRIVER = Path(__file__).resolve().parent / "browser" / "appeal_submit.cjs"
REFERRER_META = '<meta name="referrer" content="origin"/>'


def _chromium() -> str | None:
    path = os.environ.get("AMASTAN_CHROMIUM") or os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE")
    if path:
        return path if os.access(path, os.X_OK) else None
    # The full build: the headless shell has no security interstitials.
    found = sorted(glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome")))
    return found[-1] if found else None


def _playwright() -> str | None:
    for path in (os.environ.get("AMASTAN_PLAYWRIGHT_PATH"), str(ROOT / "admin-ui" / "node_modules")):
        if path:
            cand = Path(path) / "playwright-core" if Path(path).name != "playwright-core" else Path(path)
            if (cand / "package.json").is_file():
                return str(cand)
    return None


def _missing() -> str:
    if not shutil.which("node"):
        return "no node on PATH"
    if not _playwright():
        return "no playwright-core (AMASTAN_PLAYWRIGHT_PATH names a node_modules directory)"
    if not _chromium():
        return "no full Chromium (AMASTAN_CHROMIUM names one)"
    if not shutil.which("openssl"):
        return "no openssl on PATH"
    return ""


MISSING = _missing()
if MISSING and os.environ.get("AMASTAN_REQUIRE_LIVE") != "1":
    pytestmark = pytest.mark.skip(reason=f"real-browser appeal proof cannot run here: {MISSING}")


class _Servers:
    """blocked.test (HTTPS) and plain.test (HTTP) serve the block page; appeal.test (HTTP) is the appeal
    address and hands every post to the sidecar's real route."""

    def __init__(self, tmp: Path, client: TestClient) -> None:
        self.posts: list[dict] = []
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp / "site.key"),
             "-out", str(tmp / "site.crt"), "-days", "1", "-subj", "/CN=blocked.test",
             "-addext", "subjectAltName=DNS:blocked.test"],
            check=True, capture_output=True, timeout=60,
        )  # fmt: skip
        der = ssl.PEM_cert_to_DER_cert((tmp / "site.crt").read_text())
        pub = subprocess.run(["openssl", "x509", "-inform", "der", "-pubkey", "-noout"], input=der,
                             check=True, capture_output=True, timeout=30).stdout  # fmt: skip
        spki_der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub,
                                  check=True, capture_output=True, timeout=30).stdout  # fmt: skip
        self.spki = base64.b64encode(hashlib.sha256(spki_der).digest()).decode()
        servers = self

        class Page(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                parts = urlsplit(self.path)
                scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
                blocked = f"{scheme}://{self.headers.get('host')}{parts.path}"
                user = (parts.query.split("u=", 1) + [""])[1].split("&")[0] or "anonymous"
                page = classifier_io.build_block_page_html(
                    blocked, "t-acme", user, "", decided_by="block_list",
                    lang=pick_locale(self.headers.get("accept-language") or ""),
                )
                if parts.path.startswith("/old"):
                    # The page as it was before W2-PF9: the browser's default referrer policy.
                    page = page.replace(REFERRER_META, "")
                body = page.encode("utf-8")
                self.send_response(403)
                self.send_header("content-type", "text/html; charset=utf-8")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Appeal(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                keep = ("host", "origin", "referer", "content-type", "accept", "accept-language")
                headers = {k: v for k, v in self.headers.items() if k.lower() in keep}
                r = client.post("/appeal", content=body, headers=headers)
                servers.posts.append({"path": self.path, "origin": self.headers.get("origin"),
                                      "referer": self.headers.get("referer"), "status": r.status_code})  # fmt: skip
                self.send_response(r.status_code)
                for k in ("content-type", "location", "cache-control"):
                    if k in r.headers:
                        self.send_header(k, r.headers[k])
                self.send_header("content-length", str(len(r.content)))
                self.end_headers()
                self.wfile.write(r.content)

        self.https = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(tmp / "site.crt"), str(tmp / "site.key"))
        self.https.socket = ctx.wrap_socket(self.https.socket, server_side=True)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        self.appeal = ThreadingHTTPServer(("127.0.0.1", 0), Appeal)
        for s in (self.https, self.http, self.appeal):
            threading.Thread(target=s.serve_forever, daemon=True).start()

    def close(self) -> None:
        for s in (self.https, self.http, self.appeal):
            s.shutdown()
            s.server_close()


def _browse(servers: _Servers, jobs: list[dict]) -> list[dict]:
    if MISSING:
        pytest.fail(f"AMASTAN_REQUIRE_LIVE=1 but {MISSING}: this proof cannot run")
    job = {"playwright": _playwright(), "chromium": _chromium(), "spki": servers.spki,
           "resolve": ["blocked.test", "plain.test", "appeal.test"], "jobs": jobs}  # fmt: skip
    r = subprocess.run(["node", str(DRIVER), json.dumps(job)], capture_output=True, text=True, timeout=240)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
    assert r.returncode == 0 and lines, f"browser driver failed: {r.stdout[-1500:]} {r.stderr[-1500:]}"
    res = json.loads(lines[-1])
    assert res["ok"], res
    return res["jobs"]


def test_an_appeal_from_an_inspected_https_block_page_arrives(monkeypatch, tmp_path, jwt_key_paths, fake_appeals_store):  # noqa: F811
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    with TestClient(app_main.app) as client:
        servers = _Servers(tmp_path, client)
        try:
            # appeal.test plays the data address: the form posts there, the filter exempts that host.
            monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", f"http://appeal.test:{servers.appeal.server_address[1]}")
            monkeypatch.setattr(config_mod, "APPEAL_BYPASS_HOST", "appeal.test")
            hs, hp = servers.https.server_address[1], servers.http.server_address[1]
            got = _browse(servers, [
                # One user per page: each stored appeal takes that user's 5-minute slot.
                {"url": f"https://blocked.test:{hs}/old?u=carol", "locale": "fr-FR"},
                {"url": f"https://blocked.test:{hs}/page?u=alice", "locale": "fr-FR"},
                {"url": f"http://plain.test:{hp}/page?u=bob", "locale": "en-US"},
            ])  # fmt: skip
        finally:
            servers.close()

    old, https, plain = got
    fr, en = BLOCK_PAGE_STRINGS["fr-FR"], BLOCK_PAGE_STRINGS["en-US"]
    assert [p["path"] for p in servers.posts] == ["/appeal"] * 3, servers.posts
    p_old, p_https, p_plain = servers.posts

    # The fixed page: the same interstitial, then the blocked site's origin, and the appeal is stored.
    site = f"https://blocked.test:{hs}"
    assert https["interstitial"], https
    assert p_https["origin"] == site and p_https["referer"] == f"{site}/", p_https
    assert p_https["status"] == 200, p_https
    assert https["lang"] == "fr" and fr["appeal_ok"] in https["text"], https

    # The page before the fix: the post carries Origin null and no Referer, and is refused; the browser
    # shows a page in the block page's language (not JSON) that says what to do.
    assert old["interstitial"], old
    assert (p_old["origin"], p_old["referer"], p_old["status"]) == ("null", None, 403), p_old
    assert old["lang"] == "fr" and fr["appeal_err_refused"] in old["text"] and "detail" not in old["text"], old

    # A plain HTTP block page: no interstitial, its own origin, stored.
    assert not plain["interstitial"] and p_plain["origin"] == f"http://plain.test:{hp}" and p_plain["status"] == 200
    assert plain["lang"] == "en" and en["appeal_ok"] in plain["text"], plain

    stored = [(d["url"], d["user_id"]) for d in fake_appeals_store.docs]
    assert stored == [(f"{site}/page", "alice"), (f"http://plain.test:{hp}/page", "bob")], stored

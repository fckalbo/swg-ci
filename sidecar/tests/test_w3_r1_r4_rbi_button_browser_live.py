"""W3-R1 r4 ruling c (P1-1, F-165): the block page's remote-browser button in a real browser.

Headless Chromium, 127.0.0.1 only (no proxy, every other name unresolvable). Three local servers:

- the blocked site: answers the real block page (the real builder, a real appeal token) with one
  extra script whose hash is added to the page's own CSP; that script presses the button, as a user
  would. Everything else on the page (its CSP, form-action included) is the product's.
- the appliance: the real sidecar app (uvicorn, ``lifespan`` off) with in-memory stores and a fake
  remote-browser engine; ``APPEAL_BASE_URL`` points at it (the plain ``:80`` branch: no TLS here).
- the remote-browser hop: records the ticket the browser arrives with.

Checked: the form post is answered 303, the Preparing page's nonce script runs, polls the same
origin with the token header and replaces the page with the hop URL; the browser refused nothing.
The control: the same page whose ``form-action`` does not name the appliance never leaves it.

Skipped without a Chromium; with ``AMASTAN_REQUIRE_LIVE=1`` a missing browser is a failure.

W4-T1 hang timeout: FAULTHANDLER_TIMEOUT_SEC=180 (Chromium subprocess timeout=120s); dumps stacks via
faulthandler.dump_traceback_later (pytest faulthandler_timeout mechanism) if a test hangs past that.
"""

from __future__ import annotations

import base64
import glob
import hashlib
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import block_page as block_page_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import rbi_service
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests import faulthandler_hang as _fh
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis

FAULTHANDLER_TIMEOUT_SEC = 180


@pytest.fixture(autouse=True)
def _w4_t1_faulthandler():
    with _fh.armed(FAULTHANDLER_TIMEOUT_SEC):
        yield


def _chromium() -> str | None:
    for var in ("AMASTAN_CHROMIUM", "PLAYWRIGHT_CHROMIUM_EXECUTABLE", "CHROME_BIN"):
        path = os.environ.get(var)
        if path and os.access(path, os.X_OK):
            return path
    shells = sorted(glob.glob(os.path.expanduser(
        "~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell")))
    if shells:
        return shells[-1]
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            return found
    return None


CHROMIUM = _chromium()
if CHROMIUM is None and os.environ.get("AMASTAN_REQUIRE_LIVE") != "1":
    pytestmark = pytest.mark.skip(reason="no Chromium on this host (AMASTAN_CHROMIUM names one)")

PRESS = 'document.getElementById("rbi-open").click();'
PRESS_HASH = base64.b64encode(hashlib.sha256(PRESS.encode("utf-8")).digest()).decode("ascii")


def _free_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    return sock


class _Stub:
    """A one-handler HTTP server on 127.0.0.1."""

    def __init__(self, respond) -> None:
        self.seen: list[str] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                stub.seen.append(self.path)
                status, body = respond(self)
                data = body.encode("utf-8")
                self.send_response(status)
                self.send_header("content-type", "text/html; charset=utf-8")
                self.send_header("cache-control", "no-store")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _Appliance:
    """The real sidecar app on 127.0.0.1 (uvicorn in a thread, lifespan off)."""

    def __init__(self) -> None:
        import uvicorn

        self.sock = _free_socket()
        self.port = self.sock.getsockname()[1]
        cfg = uvicorn.Config(app_main.app, host="127.0.0.1", port=self.port, lifespan="off", log_level="warning")
        self.server = uvicorn.Server(cfg)
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.sock]}, daemon=True)
        self.thread.start()
        for _ in range(200):
            if self.server.started:
                return
            time.sleep(0.02)
        raise RuntimeError("the sidecar app did not start")

    def close(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)
        self.sock.close()


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    hop = _Stub(lambda h: (200, '<!DOCTYPE html><html><body><p id="hop">HOP-REACHED</p></body></html>'))
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(
        rbi_service, "list_rbi_images",
        AsyncMock(return_value=[{"image_id": "ff-1", "friendly_name": "Firefox", "enabled": True}]),
    )
    monkeypatch.setattr(
        rbi_engine, "open_for_user",
        AsyncMock(return_value={"kasm_id": "gbl_r4live00000001", "rbi_session_id": "gbl_r4live00000001",
                                "connect_url": f"http://127.0.0.1:{hop.port}/s/live/?t=ticket-live",
                                "reused": False, "engine": "goblin"}),
    )
    for name, value in (("SWG_APPLIANCE_MODE", False), ("SWG_DATA_IP", ""), ("SIDECAR_PILOT_TLS_PORT", 0),
                        ("TRUST_PROXY_CLIENT_IP", False), ("RBI_MAX_SESSIONS", 4), ("RBI_USER_MAX_PER_USER", 1),
                        ("RBI_USER_RATE_PER_HOUR", 3), ("RBI_USER_DEFAULT_MINUTES", 15),
                        ("RBI_USER_MAX_MINUTES", 30)):
        monkeypatch.setattr(config_mod, name, value)
    appliance = _Appliance()
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", f"http://127.0.0.1:{appliance.port}")
    pages: dict[str, str] = {}

    def site_page(handler):
        url = f"http://127.0.0.1:{handler.server.server_address[1]}{handler.path}"
        page = block_page_mod.build_block_page_html(url, "global", "alice", "", show_rbi=True,
                                                    request_id="0123456789abcdef0123456789abcdef")
        if handler.path.startswith("/no-form-action"):
            page = re.sub(r"(form-action &#x27;self&#x27;)[^;]*;", r"\1;", page, count=1)
        page = page.replace("script-src &#x27;sha256-", f"script-src &#x27;sha256-{PRESS_HASH}&#x27; &#x27;sha256-", 1)
        page = page.replace("</body>", f"<script>{PRESS}</script>\n</body>", 1)
        pages[handler.path] = page
        return 403, page

    site = _Stub(site_page)
    yield {"site": site, "hop": hop, "store": store, "appliance": appliance, "pages": pages}
    site.close()
    hop.close()
    appliance.close()


def _browse(url: str, tmp_path: Path, budget_ms: int = 60000, extra: tuple[str, ...] = ()) -> tuple[str, str]:
    if CHROMIUM is None:
        pytest.fail("AMASTAN_REQUIRE_LIVE=1 but no Chromium on this host: this proof cannot run")
    r = subprocess.run(
        [CHROMIUM, "--headless", "--no-sandbox", "--disable-gpu", "--no-proxy-server",
         "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", f"--user-data-dir={tmp_path / 'profile'}",
         "--lang=en-US", "--enable-logging=stderr", "--v=0", f"--virtual-time-budget={budget_ms}", *extra, "--dump-dom", url],
        capture_output=True, text=True, timeout=120,
    )
    # With --timeout headless ends non-zero; the dumped document is what the control reads.
    assert r.returncode == 0 or ("--timeout=8000" in extra and "<html" in r.stdout), r.stderr[-2000:]
    return r.stdout, r.stderr


def test_the_button_posts_303_and_the_preparing_page_opens_the_session(box, tmp_path) -> None:
    dom, log = _browse(f"http://127.0.0.1:{box['site'].port}/account/x", tmp_path)
    assert "HOP-REACHED" in dom, dom[:600]
    # Chromium may also ask the session host for /favicon.ico on its own; that request is the
    # browser's, not the launch flow's (founder 2026-12-14 "Yes, allow it"). Anything else fails.
    assert [p for p in box["hop"].seen if p != "/favicon.ico"] == ["/s/live/?t=ticket-live"], box["hop"].seen
    assert [line for line in log.splitlines() if "Refused to" in line] == []
    assert box["store"].docs and box["store"].docs[0]["purpose"] == "user_block"
    page = box["pages"]["/account/x"]
    assert f'action="http://127.0.0.1:{box["appliance"].port}/appeal/rbi/sessions"' in page
    assert "fetch(" not in page


def test_control_a_form_action_without_the_appliance_never_leaves_the_page(box, tmp_path) -> None:
    # The refused post leaves nothing pending: a short budget (the long one never ends here).
    dom, log = _browse(f"http://127.0.0.1:{box['site'].port}/no-form-action", tmp_path, budget_ms=5000,
                       extra=("--timeout=8000",))
    assert "HOP-REACHED" not in dom
    # The browser refused the post (headless shell does not log form-action refusals): it is still on
    # the block page and nothing reached the appliance.
    assert 'id="bp-root"' in dom and 'id="rbi-open"' in dom, dom[:400]
    assert box["hop"].seen == [] and not box["store"].docs
    _ = log

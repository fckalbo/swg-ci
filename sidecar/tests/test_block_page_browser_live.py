"""W2-PF4: the block page in a real browser (headless Chromium), served on 127.0.0.1 by this test.

W2-P's page was never opened in a browser. Its Content-Security-Policy carried the hash of the script
and of the style sheet without the white space around them on the page, so every browser refused both:
the page stayed English and unstyled whatever the browser's language. Here a browser set to French, and
one set to Arabic, load the page the real builder renders for the ``Accept-Language`` they send:

- the document the browser ends up with is ``lang="fr"`` / ``lang="ar" dir="rtl"``, in that language;
- the page's script ran (it marks the card ``data-ready``) and the browser refused nothing;
- a page whose script no longer matches its CSP does not run it (the control: the check sees a refusal).

Skipped without a Chromium; with ``AMASTAN_REQUIRE_LIVE=1`` a missing browser is a failure. The browser
reaches 127.0.0.1 only (no proxy, every other name unresolvable).

W4-T1 hang timeout: FAULTHANDLER_TIMEOUT_SEC=120 (Chromium subprocess timeout=90s); dumps stacks via
faulthandler.dump_traceback_later (pytest faulthandler_timeout mechanism) if a test hangs past that.
"""

from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from sidecar.app import classifier_io
from sidecar.app.block_page_i18n import BLOCK_PAGE_STRINGS, REASON_I18N, pick_locale
from sidecar.tests import faulthandler_hang as _fh

FAULTHANDLER_TIMEOUT_SEC = 120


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


class _Site:
    """A blocked site as the proxy answers it: 403 and the block page for the request's Accept-Language."""

    def __init__(self) -> None:
        self.seen: list[dict] = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                header = self.headers.get("accept-language") or ""
                site.seen.append({"path": self.path, "accept_language": header})
                page = classifier_io.build_block_page_html(
                    f"http://{self.headers.get('host')}{self.path}", "t-acme", "alice", "",
                    decided_by="block_list", request_id="0123456789abcdef0123456789abcdef", lang=pick_locale(header),
                )
                if self.path.startswith("/script-changed"):
                    page = page.replace("<script>", "<script>/* changed after the hash */", 1)
                body = page.encode("utf-8")
                self.send_response(403)
                self.send_header("content-type", "text/html; charset=utf-8")
                self.send_header("cache-control", "no-store")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def site(jwt_key_paths):
    s = _Site()
    yield s
    s.close()


def _open(url: str, lang: str, tmp_path: Path) -> tuple[str, str]:
    """(the document after the page's script ran, what the browser logged)."""
    if CHROMIUM is None:
        pytest.fail("AMASTAN_REQUIRE_LIVE=1 but no Chromium on this host: this proof cannot run")
    profile = tmp_path / f"profile-{lang}"
    r = subprocess.run(
        [CHROMIUM, "--headless", "--no-sandbox", "--disable-gpu", "--no-proxy-server",
         "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", f"--user-data-dir={profile}",
         f"--lang={lang}", f"--accept-lang={lang}", "--enable-logging=stderr", "--v=0",
         "--virtual-time-budget=2000", "--dump-dom", url],
        capture_output=True, text=True, timeout=90,
    )
    assert r.returncode == 0, r.stderr[-2000:]
    return r.stdout, r.stderr


def _refusals(log: str) -> list[str]:
    """What the browser refused to load or run. Its note that ``frame-ancestors`` in a ``<meta>`` is ignored
    is not a refusal: the Wasm filter sends that directive as a header (``send_block_page``)."""
    return [line for line in log.splitlines() if "Refused to" in line]


@pytest.mark.parametrize("lang,locale,direction", [("fr-FR", "fr-FR", "ltr"), ("ar", "ar-SA", "rtl"), ("en-US", "en-US", "ltr")])
def test_browser_shows_the_page_in_its_language_and_refuses_nothing(site, tmp_path, lang, locale, direction) -> None:
    dom, log = _open(f"http://127.0.0.1:{site.port}/account/login?x=1", lang, tmp_path)
    copy = BLOCK_PAGE_STRINGS[locale]
    assert site.seen and pick_locale(site.seen[0]["accept_language"]) == locale, site.seen
    assert re.search(rf'<html lang="{copy["lang"]}" dir="{direction}">', dom), dom[:300]
    assert f"<title>{copy['title']}</title>" in dom
    assert copy["submit"] in dom and REASON_I18N[locale]["block_list"].split("'")[0] in dom
    if locale != "en-US":
        assert "Access blocked" not in dom and "Submit appeal" not in dom
    assert _refusals(log) == [], "the browser refused part of the page"
    assert re.search(r'id="bp-root"[^>]*data-ready="1"', dom), "the page's script did not run"
    assert 'method="post"' in dom and 'name="appeal_token"' in dom


def test_browser_refuses_a_script_that_does_not_match_the_csp(site, tmp_path) -> None:
    """The control: a script that differs from its hash by a comment does not run (W2-P's page: every script).
    Read from the document, not the console log, so the control cannot pass or fail on log timing."""
    dom, _log = _open(f"http://127.0.0.1:{site.port}/script-changed", "fr-FR", tmp_path)
    assert '<html lang="fr" dir="ltr">' in dom, dom[:200]
    assert 'id="bp-root"' in dom
    assert not re.search(r'id="bp-root"[^>]*data-ready="1"', dom), "a script outside the CSP ran"

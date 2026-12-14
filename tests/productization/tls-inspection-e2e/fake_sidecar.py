"""E2E fake sidecar: fixed verdicts, records what the Wasm filter asked.

Also the appeal route, as far as the proxy is concerned: the block answer carries a page with the
product's form (sidecar/app/block_page.py: ``action={APPEAL_BASE_URL}/appeal``, hidden ``url``,
``appeal_token``, ``csrf_token``), and POST /appeal records what arrived and accepts a token
this fake issued, once. E2E_APPEAL_BASE_URL is the appliance's appeal address in the harness.
"""
import html
import json
import os
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEEN = []
APPEAL_BASE = (os.environ.get("E2E_APPEAL_BASE_URL") or "").rstrip("/")
TOKENS = {}                # appeal token -> (blocked URL, csrf token); removed when used
LOCK = threading.Lock()


def block_page(url):
    """The block page as far as an appeal needs it: the product's form, a new token for this URL."""
    token, csrf = secrets.token_urlsafe(24), secrets.token_urlsafe(12)
    with LOCK:
        TOKENS[token] = (url, csrf)
    esc = lambda s: html.escape(s, quote=True)  # noqa: E731
    action = f"{APPEAL_BASE}/appeal" if APPEAL_BASE else "/appeal"
    return (f'<!DOCTYPE html><html><body><h1>E2E BLOCKED</h1>\n<form method="post" action="{esc(action)}">\n'
            f'<input type="hidden" name="url" value="{esc(url)}"/>\n'
            f'<input type="hidden" name="appeal_token" value="{esc(token)}"/>\n'
            f'<input type="hidden" name="csrf_token" value="{esc(csrf)}"/>\n'
            '<textarea name="reason"></textarea><button type="submit">Submit appeal</button></form></body></html>')


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("content-type", "text/html; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/appeal":      # the sidecar's GET /appeal: a probe answer, no form
            SEEN.append({"url": "appeal", "method": "APPEAL_GET", "client_ip": "", "host": self.headers.get("host", "")})
            return self._html(200, "<p>Use the block page form to submit an appeal (POST).</p>")
        self._send(200, SEEN if self.path == "/seen" else {"ok": True})

    def _appeal(self, raw):
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8", "replace")).items()}
        with LOCK:
            issued = TOKENS.pop(form.get("appeal_token", ""), None)
        ok = issued is not None and issued == (form.get("url"), form.get("csrf_token"))
        SEEN.append({"url": form.get("url", ""), "method": "APPEAL", "client_ip": "", "accepted": ok,
                     "host": self.headers.get("host", ""), "origin": self.headers.get("origin", ""),
                     "reason": form.get("reason", ""),
                     "amastan_headers": sorted(k.lower() for k in self.headers if k.lower().startswith("x-amastan"))})
        if not ok:
            return self._html(401, "<p>E2E APPEAL REFUSED</p>")
        self._html(200, "<p>E2E APPEAL RECEIVED</p>")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path.split("?")[0] == "/appeal":
            return self._appeal(raw)
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        if self.path.startswith("/scan/file"):
            infected = b"E2E-EICAR-TEST" in raw
            SEEN.append({"url": "scan", "method": "SCAN", "client_ip": "", "infected": infected})
            return self._send(200, {"verdict": "infected" if infected else "clean", "mode": "block"})
        if self.path.startswith("/dlp/tap/"):
            import base64
            chunk = base64.b64decode(req.get("chunk_b64") or "")
            SEEN.append({"url": str(req.get("url", "")), "method": "TAP", "client_ip": "",
                         "path": self.path, "chunk": chunk.decode("utf-8", "replace")[:200]})
            return self._send(200, {"queued": True})
        if not self.path.startswith("/classify"):
            return self._send(200, {"ok": True})
        url, method = str(req.get("url", "")), str(req.get("method", ""))
        SEEN.append({"url": url, "method": method, "client_ip": req.get("client_ip", "")})
        if method == "CONNECT":
            return self._send(200, {"verdict": "allow", "score": 0.1, "inspect": "passthrough.test" not in url})
        if "blocked.test" in url:
            return self._send(200, {"verdict": "block", "score": 0.99, "block_html": block_page(url)})
        return self._send(200, {"verdict": "allow", "score": 0.1})

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()

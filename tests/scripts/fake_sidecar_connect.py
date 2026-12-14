"""Live-test fake sidecar (F-084, W2-A): the real CONNECT decision (sidecar/app/connect_policy.py, mounted
at /connect_policy.py) with a fixed policy from the environment, a name block list, and a record of every
tunnel audit the Wasm filter sends (with the reason the real sidecar computes for it).

E2E_INSPECTION=1|0, E2E_EXTRA_PORTS=8443,..., E2E_ALLOWED_IPS=..., E2E_BLOCKED=<names and IPs>.
"""
import importlib.util
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

spec = importlib.util.spec_from_file_location("connect_policy", "/connect_policy.py")
cp = importlib.util.module_from_spec(spec)
sys.modules["connect_policy"] = cp   # dataclasses need the module registered before it runs
spec.loader.exec_module(cp)


def _set(name):
    return {x.strip().lower() for x in os.environ.get(name, "").split(",") if x.strip()}


INSPECTION = os.environ.get("E2E_INSPECTION", "1") == "1"
EXTRA = frozenset(int(p) for p in _set("E2E_EXTRA_PORTS"))
BUNDLE_FETCHES = [0]
ALLOWED, BLOCKED = _set("E2E_ALLOWED_IPS"), _set("E2E_BLOCKED")
SEEN, AUDITS, ACTIVITY = [], [], []   # ACTIVITY: the rows the real sidecar writes (classify time)


def decide(url):
    return cp.decide_connect(url, inspection=INSPECTION, extra_ports=EXTRA, ip_allowed=lambda ip: ip in ALLOWED,
                             ip_blocked=lambda ip: ip in BLOCKED, operator_suffixes=())


def host_of(url):
    return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/seen":
            return self._send(200, {"classify": SEEN, "audits": AUDITS, "activity": ACTIVITY,
                                    "bundle_fetches": BUNDLE_FETCHES[0]})
        if self.path.startswith("/edge-policy/bundle"):
            # Since W2-B1 the filter applies the port list to requests inside an inspected tunnel too,
            # and learns the admin's extra ports from the bundle (sidecar/app/edge_policy/bundle_route.py).
            BUNDLE_FETCHES[0] += 1
            return self._send(200, {"version": 0, "bundle": {},
                                    "http_ports": sorted({80, 443} | set(EXTRA)),
                                    "connect_ports": sorted({443} | set(EXTRA))})
        self._send(200, {"ok": True})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        url, method = str(req.get("url", "")), str(req.get("method", "")).upper()
        if self.path.startswith("/audit/tunnel"):
            d = decide(url)      # what the real log_connect_tunnel_audit records (connect_policy.audit_reason)
            AUDITS.append({"url": url, "verdict": req.get("verdict"), "reason": cp.audit_reason(d)})
            return self._send(200, {"ok": True})
        if not self.path.startswith("/classify"):
            return self._send(200, {"ok": True})
        SEEN.append({"url": url, "method": method})
        if method == "CONNECT":
            d = decide(url)
            if d.action == "refuse":
                ACTIVITY.append({"url": url, "verdict": "block", "reason": d.reason})
                return self._send(200, {"verdict": "block", "score": 1.0, "reason": d.reason, "cacheable": False,
                                        "block_html": cp.refusal_html(d.reason)})
            if host_of(url) in BLOCKED:   # a blocked name: inspected, then the block page inside the tunnel
                return self._send(200, {"verdict": "block", "score": 1.0, "reason": "blocklisted",
                                        "cacheable": False, "inspect": d.action == "inspect"})
            if d.action == "tunnel" or (d.action == "inspect" and d.is_ip):
                ACTIVITY.append({"url": url, "verdict": "allow", "reason": cp.audit_reason(d)})
            return self._send(200, {"verdict": "allow", "score": 0.1, "cacheable": False,
                                    "inspect": d.action == "inspect"})
        if host_of(url) in BLOCKED:
            return self._send(200, {"verdict": "block", "score": 1.0, "block_html": "<h1>E2E BLOCKED</h1>"})
        return self._send(200, {"verdict": "allow", "score": 0.1})

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()

"""AI guard e2e fake sidecar, in one of two roles (argv[1]):

classify  (front network, for Envoy's Wasm filter): fixed verdicts. Every request is allowed,
          every CONNECT is inspected; /scan/file says clean; DLP taps are accepted.
          GET /edge-policy/bundle answers {"version": 0, "bundle": {}, "ai_guard": ...} (the Wasm
          filter's 60 s refresh: the app list and fail modes, E2E_AI_APPS at start, the same list
          as the static plugin config). POST /__e2e/bundle {"fail_mode": {app: open|closed}}
          changes it; GET /__e2e/bundle shows it and how often it was fetched.
guard     (the guard's internal network, for the ai-guard container): GET /internal/ai-guard/policy
          answers policy v2 (the test catalogue, a keyword rule, an exception); events, counters and
          heartbeats are checked against the sidecar's models (sidecar/app/ai_pack/internal_routes.py:
          keys and types) and recorded, raw bodies included. The token is AI_GUARD_INTERNAL_TOKEN.
          GET /__e2e/seen dumps it all. With REDIS_PASSWORD (the default Redis user, as the real
          sidecar has):
            POST /__e2e/policy {"apps": {id: {field: value}}, "status": 200|503}  changes the
                 policy (and writes its version to ai:policy:version, as the sidecar does) or what
                 the policy route answers;
            GET  /__e2e/policy  the policy as served (no token: the drill runner reads it);
            POST /__e2e/identity {"ip": ip, "raw": json-string | null}  sets (or deletes) the
                 heartbeat IP -> PC record the guard reads; answers the old one.
"""
import copy
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = sys.argv[1] if len(sys.argv) > 1 else "classify"
LOCK = threading.Lock()


def _redis(*args):
    """One command to redis-master as the default user (RESP over a socket: the fake has no redis package)."""
    def enc(*a):
        out = [b"*%d\r\n" % len(a)]
        for x in a:
            x = x.encode() if isinstance(x, str) else x
            out.append(b"$%d\r\n%s\r\n" % (len(x), x))
        return b"".join(out)

    def reply(f):
        line = f.readline().rstrip(b"\r\n")
        if line[:1] == b"$":
            n = int(line[1:])
            return None if n < 0 else f.read(n + 2)[:-2].decode()
        if line[:1] == b"-":
            raise RuntimeError(line.decode())
        return line[1:].decode()

    with socket.create_connection(("redis-master", 6379), timeout=3) as s:
        f = s.makefile("rb")
        s.sendall(enc("AUTH", os.environ["REDIS_PASSWORD"]) + enc(*args))
        reply(f)
        return reply(f)


class Server(ThreadingHTTPServer):
    """No Nagle: a fake must not add its own 40 ms (delayed ACK) to what check 17 measures."""
    daemon_threads = True

    def get_request(self):
        conn, addr = super().get_request()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return conn, addr

# ------------------------------------------------------------------ guard role

def _app(app_id, host, mode, fail_mode):
    # The shape of sidecar/app/ai_pack/policy_store.build_policy's apps.
    return {"id": app_id, "class": "chat", "hosts": [host], "mode": mode, "fail_mode": fail_mode,
            "warn_level": "record", "cannot_check": "block", "actions": {}}


_WARN_ONLY = ("business_id", "classification")
_TYPES = ("card_number", "bank_account", "national_id", "secret_key", "password", "business_id", "classification")
# Policy v2 (build_policy): the built-in action table, one keyword rule in preview, one exception by user.
POLICY_BODY = {
    "enabled": True,
    "cannot_check": "block",
    "body_cap_bytes": 1048576,
    "apps": [
        _app("aitest", "ai.test", "check", "open"),
        _app("closedtest", "closed.test", "check", "closed"),
        _app("blockedtest", "blocked.test", "block", "open"),
    ],
    "actions": {c: {t: ("warn" if t in _WARN_ONLY else "block") for t in _TYPES} for c in ("chat", "api", "coding", "mcp")},
    "keywords": [{"id": "kw_0a1b2c3d", "phrases": ["projet atlas"], "action": "warn", "mode": "preview"}],
    "exceptions": [{"id": "ex_0a1b2c3d", "users": ["it.admin"], "pcs": [], "reasons": ["classification"],
                    "expires_at": time.time() + 7 * 86400}],
}
VERSION_KEY = "ai:policy:version"
SOURCE_KEY = "tenant:global:swg:source_by_ip:{ip}"


def _versioned(body):
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"version": digest[:12], **body}


POLICY = _versioned(POLICY_BODY)
STATE = {"events": [], "counters": [], "heartbeats": [], "raw": [], "invalid": [], "policy_pulls": 0, "bad_token": 0,
         "policy_status": 200, "policy_refused": 0}

_ID = re.compile(r"^[a-z0-9_]{1,64}$")
_VERSION = re.compile(r"^[a-z0-9_.-]{1,64}$")
_HOST = re.compile(r"^[a-z0-9.-]{1,253}$")
_RULE = re.compile(r"^kw_[0-9a-f]{8}$")
_EXCEPTION = re.compile(r"^ex_[0-9a-f]{8}$")
# Plan 5 Task 5 added would, rules, rules_block, rules_record, exception and drill (the sidecar defaults them; this
# guard always sends them).
EVENT_KEYS = {"id", "ts", "app", "app_class", "level", "client_ip", "identity", "decision", "mode", "reason",
              "detectors", "masked_samples", "reader_version", "latency_ms", "dest_host", "content_length",
              "would", "rules", "rules_block", "rules_record", "exception", "drill"}


def _rule_ids(v):
    return isinstance(v, list) and len(v) <= 16 and all(isinstance(r, str) and _RULE.match(r) for r in v)


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def event_problems(ev):
    """What the sidecar's Event model (extra="forbid") would refuse; [] when it would accept."""
    if not isinstance(ev, dict):
        return ["not an object"]
    p = []
    if set(ev) != EVENT_KEYS:
        p.append(f"keys {sorted(set(ev) ^ EVENT_KEYS)}")
        return p
    try:
        uuid.UUID(ev["id"])
    except (TypeError, ValueError, AttributeError):
        p.append("id")
    try:
        ipaddress.ip_address(ev["client_ip"])
    except ValueError:
        p.append("client_ip")
    checks = {
        "ts": _num(ev["ts"]),
        "app": isinstance(ev["app"], str) and _ID.match(ev["app"]),
        "app_class": ev["app_class"] in ("chat", "api", "coding", "mcp"),
        "level": ev["level"] in ("universal", "raw", "none"),
        "decision": ev["decision"] in ("block", "record")
        or (ev["decision"] == "allow" and (ev["mode"] == "preview" or ev["exception"] is not None)),
        "mode": ev["mode"] == "enforce" or (ev["mode"] == "preview" and ev["decision"] == "allow" and ev["would"] is not None),
        "would": ev["would"] in ("block", "record", None),
        "rules": _rule_ids(ev["rules"]),
        # each rule's own outcome: rules that hit, one outcome each
        "rules_block": _rule_ids(ev["rules_block"]) and _rule_ids(ev["rules"])
        and set(ev["rules_block"]) <= set(ev["rules"]),
        "rules_record": _rule_ids(ev["rules_record"]) and _rule_ids(ev["rules"])
        and set(ev["rules_record"]) <= set(ev["rules"]) and not set(ev["rules_record"]) & set(ev["rules_block"] or []),
        "exception": ev["exception"] is None or (isinstance(ev["exception"], str) and _EXCEPTION.match(ev["exception"])),
        "drill": isinstance(ev["drill"], bool),
        "reason": isinstance(ev["reason"], str) and _ID.match(ev["reason"]),
        "reader_version": isinstance(ev["reader_version"], str) and _VERSION.match(ev["reader_version"]),
        "latency_ms": _num(ev["latency_ms"]),
        "dest_host": isinstance(ev["dest_host"], str) and _HOST.match(ev["dest_host"]),
        "content_length": isinstance(ev["content_length"], int),
        "masked_samples": isinstance(ev["masked_samples"], list) and len(ev["masked_samples"]) <= 5
        and all(isinstance(s, str) and len(s) <= 120 for s in ev["masked_samples"]),
        "detectors": isinstance(ev["detectors"], list) and all(
            isinstance(d, dict) and {"type", "certainty", "count"} <= set(d) <= {"type", "certainty", "count", "capped"}
            and isinstance(d.get("capped", False), bool)
            and d["certainty"] in ("near_certain", "likely") for d in ev["detectors"]),
        "identity": isinstance(ev["identity"], dict)
        and set(ev["identity"]) == {"source", "hostname", "os_user", "device_id"}
        and ev["identity"]["source"] in ("agent", "ip"),
    }
    p += [k for k, ok in checks.items() if not ok]
    return p


class Guard(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _token_ok(self):
        if self.headers.get("x-swg-internal-token", "") == os.environ["AI_GUARD_INTERNAL_TOKEN"]:
            return True
        with LOCK:
            STATE["bad_token"] += 1
        self._send(401, {"detail": "invalid internal token"})
        return False

    def do_GET(self):
        if self.path == "/__e2e/seen":
            with LOCK:
                return self._send(200, STATE)
        if self.path == "/__e2e/policy":
            with LOCK:
                return self._send(200, POLICY)
        if self.path == "/internal/ai-guard/policy":
            if not self._token_ok():
                return
            with LOCK:
                status = STATE["policy_status"]
                if status != 200:
                    STATE["policy_refused"] += 1
                else:
                    STATE["policy_pulls"] += 1
                policy = POLICY
            if status != 200:
                return self._send(status, {"detail": "policy store unavailable"})
            return self._send(200, policy)
        self._send(404, {"detail": "not found"})

    def _e2e(self, raw):
        global POLICY
        try:
            doc = json.loads(raw or b"{}")
        except ValueError:
            return self._send(422, {"detail": "bad json"})
        if self.path == "/__e2e/policy":
            with LOCK:
                body = {k: copy.deepcopy(v) for k, v in POLICY.items() if k != "version"}
                for app in body["apps"]:
                    app.update((doc.get("apps") or {}).get(app["id"]) or {})
                changed = bool(doc.get("apps"))
                if changed:
                    POLICY = _versioned(body)
                if "status" in doc:
                    STATE["policy_status"] = int(doc["status"])
                version, status = POLICY["version"], STATE["policy_status"]
            redis = _redis("SET", VERSION_KEY, version) if changed else None
            return self._send(200, {"version": version, "status": status, "redis": redis})
        if self.path == "/__e2e/identity":
            key = SOURCE_KEY.format(ip=str(ipaddress.ip_address(doc["ip"])))
            old = _redis("GET", key)
            _redis("SET", key, doc["raw"]) if doc.get("raw") is not None else _redis("DEL", key)
            return self._send(200, {"old": old})
        self._send(404, {"detail": "not found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path.startswith("/__e2e/"):
            return self._e2e(raw)
        if not self.path.startswith("/internal/ai-guard/"):
            return self._send(404, {"detail": "not found"})
        with LOCK:
            STATE["raw"].append({"path": self.path, "body": raw.decode("utf-8", "replace")})
        if not self._token_ok():
            return
        try:
            doc = json.loads(raw)
        except ValueError:
            return self._send(422, {"detail": "bad json"})
        if self.path == "/internal/ai-guard/events":
            events = doc.get("events") if isinstance(doc, dict) else None
            if not isinstance(events, list) or len(events) > 200:
                return self._send(422, {"detail": "events"})
            with LOCK:
                for ev in events:
                    bad = event_problems(ev)
                    if bad:
                        STATE["invalid"].append({"event": ev, "problems": bad})
                    else:
                        STATE["events"].append(ev)
            return self._send(200, {"stored": len(events), "skipped": 0})
        if self.path == "/internal/ai-guard/counters":
            with LOCK:
                STATE["counters"].append(doc)
            return self._send(200, {"stored": len(doc.get("counts") or [])})
        if self.path == "/internal/ai-guard/heartbeat":
            with LOCK:
                STATE["heartbeats"].append(doc)
            return self._send(200, {"ok": True})
        self._send(404, {"detail": "not found"})

    def log_message(self, *a):
        pass


# ------------------------------------------------------------------ classify role

SEEN = []
# What the Wasm filter's bundle refresh carries (sidecar/app/edge_policy: "ai_guard"); the same list as the static config.
BUNDLE_AI = {"enabled": True, "apps": json.loads(os.environ.get("E2E_AI_APPS") or "[]")}
BUNDLE = {"fetches": 0, "last_fetch": 0.0, "bearer": 0}


class Classify(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        with LOCK:
            if self.path == "/edge-policy/bundle":
                BUNDLE["fetches"] += 1
                BUNDLE["last_fetch"] = time.time()
                BUNDLE["bearer"] += (self.headers.get("authorization") or "").startswith("Bearer ")
                return self._send(200, {"version": 0, "bundle": {}, "ai_guard": BUNDLE_AI})
            if self.path == "/__e2e/bundle":
                return self._send(200, {"ai_guard": BUNDLE_AI, **BUNDLE})
            self._send(200, SEEN if self.path == "/seen" else {"ok": True})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path == "/__e2e/bundle":
            doc = json.loads(raw or b"{}")
            with LOCK:
                for app in BUNDLE_AI["apps"]:
                    app["fail_mode"] = (doc.get("fail_mode") or {}).get(app["id"], app["fail_mode"])
                return self._send(200, {"ai_guard": BUNDLE_AI, **BUNDLE})
        if self.path.startswith("/scan/file"):
            return self._send(200, {"verdict": "clean", "mode": "block"})
        if self.path.startswith("/dlp/tap/"):
            return self._send(200, {"queued": True})
        if not self.path.startswith("/classify"):
            return self._send(200, {"ok": True})
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        method = str(req.get("method", ""))
        with LOCK:
            SEEN.append({"url": str(req.get("url", "")), "method": method, "client_ip": req.get("client_ip", "")})
        if method == "CONNECT":
            return self._send(200, {"verdict": "allow", "score": 0.1, "inspect": True})
        return self._send(200, {"verdict": "allow", "score": 0.1})

    def log_message(self, *a):
        pass


Server(("0.0.0.0", 8000), Guard if ROLE == "guard" else Classify).serve_forever()

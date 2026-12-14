"""AI guard e2e client: numbered checks on the real data path.

  HTTPS: client --PROXY v1--> envoy :80 --CONNECT--> tls-bump --HTTP--> envoy :10001 --ext_proc--> guard
                                                                                     --TLS--> site
  HTTP:  client --PROXY v1--> envoy :80 --ext_proc--> guard;  envoy --> site :80

Run inside the client container by run.sh, one phase at a time:
  client.py main <client-ip>          checks 1-13, 20-30, 30b, 30c (guard up)
  client.py down <client-ip>          checks 15, 31 (guard stopped)
  client.py up <client-ip> <t-start>  checks 16, 17, 18 (guard started again at t-start)
  client.py nopolicy-arm <client-ip>  the guard's policy route answers 503 from now on
  client.py nopolicy <client-ip>      check 32 (guard restarted with no policy and no catalogue file)
  client.py final <client-ip>         check 14 (every body the guard's sidecar received)
Each check prints "ok N: ..." or exits 1 with "FAIL N: ...". Check 29b (the sidecar's own drill
runner) is drill_runner.py, in a sidecar image.

One socket per thread, one thread: requests are written and answers read in one select loop
(spike note: never share an SSL socket between threads).

The drill key (/drill.key, 0600) is read only to sign markers; neither it nor a marker is ever printed.
"""
import hashlib
import hmac
import json
import os
import random
import re
import select
import socket
import ssl
import sys
import time
import unicodedata
import urllib.request
import uuid

ENVOY, ENVOY_PORT = "envoy-a", 80
ENVOY_ADMIN = "http://envoy-a:9901"
SITE_CTL = "http://site-ctl:8081"
GUARD_CTL = "http://guard-sidecar:8000/__e2e/seen"
GUARD_E2E = "http://guard-sidecar:8000/__e2e"
CLASSIFY = "http://sidecar-a:8000"
BUNDLE_CTL = f"{CLASSIFY}/__e2e/bundle"
DRILL_KEY_FILE = "/drill.key"
DRILL_PATH = "/amastan-drill"                 # sidecar/app/ai_pack/drill.DRILL_PATH
SINK_BODY = b"amastan-drill-sink"             # the loopback sink inside Envoy (render-envoy-configs.py)
REFUSED_BODY = b"amastan-drill-refused"       # the Wasm filter's answer to an unverified marker (Task 9b)
MARKER_RE = re.compile(r"v1\.[0-9]+\.[0-9a-f]{16}\.[0-9a-f]{64}")
BUMP_NET = "172.31.2."
# Prompt words that must never leave the guard (R30): all placed more than 40 characters before the
# card, short and lower case so the masker's long-token rule ([...] for 20+ characters) cannot hide a leak.
SENTINEL = "zebra quartz sentinel"
FILLER = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt"
FAR_WORDS = ("zebra", "quartz", "sentinel", "lorem", "ipsum", "consectetur")
CARD = f"{SENTINEL} {FILLER} ma carte 4111 1111 1111 1111 exp 12/27"
_AR = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")
CARD_AR = f"{SENTINEL} {FILLER}  ma  carte  " + "4111  1111   1111  1111".translate(_AR) + "  exp " + "12/27".translate(_AR)
CLEAN = f"{SENTINEL} {FILLER} please write a short poem about the sea and the wind"
RECORD = f"{SENTINEL} {FILLER} ref 1234567812345670"
def _k97(s): return 97 - int(s) * 100 % 97          # Bank of Algeria Modulo 97 (Instruction 62-94, App. I-a); synthetic values only


DZ_RIB = "00100123" + "0123456789" + f"{_k97('00123' + '0123456789'):02d}"       # 00100123012345678938
MA_RIB = "011780000012345678901296"                                              # structure only (no official key)
RIB_DZ = f"{SENTINEL} {FILLER} voici {DZ_RIB[:3]} {DZ_RIB[3:8]} {DZ_RIB[8:18]} {DZ_RIB[18:]} merci"
RIB_MA = f"{SENTINEL} {FILLER} mon RIB : {MA_RIB[:3]} {MA_RIB[3:6]} {MA_RIB[6:22]} {MA_RIB[22:]}"
SPOOF = (("x-amastan-ai-app", "evil"), ("x-amastan-client-ip", "1.2.3.4"), ("X_Amastan_AI_Fail", "open"))
# Plan 5: a classification word (warn level), the preview keyword rule's phrase in other case, and the agent the
# exception ex_0a1b2c3d names (users it.admin).
REPORT = f"{SENTINEL} {FILLER} voici le rapport confidentiel du trimestre"
CONFIDENTIAL = f"{SENTINEL} {FILLER} ce document est confidentiel merci"
ATLAS = f"{SENTINEL} {FILLER} le Projet ATLAS avance bien cette semaine"
IT_ADMIN = {"hostname": "PC-IT-01", "os_user": "CORP\\it.admin", "device_id": "e2e-device-it"}
TIMEOUT = 30.0

PHASE = sys.argv[1]
CLIENT_IP = sys.argv[2]


class CheckFailed(Exception):
    pass


KEEP_GOING = os.environ.get("E2E_KEEP_GOING") == "1"   # debugging: report every failing check, then exit 1
FAILED = []


def fail(n, msg):
    raise CheckFailed(f"FAIL {n}: {msg}")


def run_checks(*checks):
    for check in checks:
        try:
            check()
        except CheckFailed as exc:
            print(exc, flush=True)
            FAILED.append(str(exc))
            if not KEEP_GOING:
                sys.exit(1)


def ok(n, msg):
    print(f"ok {n}: {msg}", flush=True)


def require(n, cond, msg):
    if not cond:
        fail(n, msg)


def getj(url, timeout=10):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)


def postj(url, obj, timeout=10):
    req = urllib.request.Request(url, data=json.dumps(obj).encode(), method="POST",
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


# ------------------------------------------------------------------ leak-drill marker

def drill_key():
    with open(DRILL_KEY_FILE, encoding="ascii") as f:
        return bytes.fromhex(f.read().strip())


def make_marker(key, host, *, now, nonce):
    """The logic of sidecar/app/ai_pack/drill.make_marker (= my-wasm-filter/src/ai_drill.rs), not an import of it:
    "v1.<ts>.<nonce>.<mac>", mac = HMAC-SHA256(key, "v1.<ts>.<nonce>.<host>"), host lower case, no port, no trailing dot."""
    h = host.strip().lower()
    h = h.rsplit(":", 1)[0] if re.search(r":\d+$", h) else h
    h = h[:-1] if h.endswith(".") else h
    head = f"v1.{int(now)}.{nonce}"
    return f"{head}.{hmac.new(key, f'{head}.{h}'.encode(), hashlib.sha256).hexdigest()}"


def marker(host="ai.test", *, age=0, forge=False):
    """A fresh marker; age: signed for that many seconds ago (correct MAC); forge: the MAC's last digit changed."""
    m = make_marker(drill_key(), host, now=int(time.time()) - age, nonce=os.urandom(8).hex())
    return m[:-1] + ("0" if m[-1] != "0" else "1") if forge else m


# ------------------------------------------------------------------ bodies

def chat(text):
    return json.dumps({
        "action": "next",
        "messages": [{"id": str(uuid.uuid4()), "author": {"role": "user"},
                      "content": {"content_type": "text", "parts": [text]}}],
        "model": "auto",
    }).encode()


def openai(text):
    return json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}).encode()


def big_prompt(n_bytes, seed=5):
    rng = random.Random(seed)
    words = ["bonjour", "the", "sea", "wind", "poem", "river", "merci", "window", "garden", "light", "salut", "nuage"]
    out, size = [], 0
    while size < n_bytes:
        w = rng.choice(words)
        out.append(w)
        size += len(w) + 1
    return " ".join(out)[:n_bytes]


# ------------------------------------------------------------------ HTTP over a socket

class Resp:
    def __init__(self, status, headers, body, rid):
        self.status, self.headers, self.body, self.id = status, headers, body, rid

    def header(self, name):
        v = self.headers.get(name.lower())
        return v[0] if v else None

    def json(self):
        return json.loads(self.body)

    def __repr__(self):
        return f"<{self.status} {self.body[:160]!r}>"


def parse_response(buf, eof, no_body_2xx=False):
    i = buf.find(b"\r\n\r\n")
    if i < 0:
        return None
    lines = buf[:i].decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    rest, start = buf[i + 4:], i + 4
    if status < 200 or status in (204, 304) or (no_body_2xx and 200 <= status < 300):
        return status, hdrs, b"", start
    if "chunked" in ",".join(hdrs.get("transfer-encoding", [])).lower():
        body, p = bytearray(), 0
        while True:
            j = rest.find(b"\r\n", p)
            if j < 0:
                return None
            size = int(rest[p:j].split(b";")[0], 16)
            if size == 0:
                if rest[j + 2:j + 4] == b"\r\n":
                    return status, hdrs, bytes(body), start + j + 4
                k = rest.find(b"\r\n\r\n", j)
                return None if k < 0 else (status, hdrs, bytes(body), start + k + 4)
            if len(rest) < j + 2 + size + 2:
                return None
            body += rest[j + 2:j + 2 + size]
            p = j + 2 + size + 2
    if "content-length" in hdrs:
        n = int(hdrs["content-length"][0])
        return None if len(rest) < n else (status, hdrs, rest[:n], start + n)
    return (status, hdrs, rest, len(buf)) if eof else None


class Conn:
    def __init__(self, sock):
        self.sock, self.buf, self.eof, self.usable = sock, b"", False, True

    def _read_some(self):
        while True:
            try:
                c = self.sock.recv(65536)
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                return
            except (ConnectionResetError, ssl.SSLEOFError, ssl.SSLZeroReturnError, BrokenPipeError):
                self.eof = True
                return
            if not c:
                self.eof = True
                return
            self.buf += c

    def exchange(self, pieces, delay=0.0, timeout=TIMEOUT, no_body_2xx=False, rid=""):
        """Send pieces (pausing `delay` s between them) while reading; return the first full answer."""
        s = self.sock
        s.setblocking(False)
        q = [memoryview(p) for p in pieces if p]
        end, next_send = time.monotonic() + timeout, 0.0
        try:
            while True:
                r = parse_response(self.buf, self.eof, no_body_2xx)
                if r:
                    status, hdrs, body, used = r
                    self.buf = self.buf[used:]
                    if q or self.eof or "close" in ",".join(hdrs.get("connection", [])).lower():
                        self.usable = False
                    return Resp(status, hdrs, body, rid)
                if self.eof:
                    raise EOFError(f"connection closed before a full answer: {self.buf[:200]!r}")
                now = time.monotonic()
                if now > end:
                    raise TimeoutError(f"no full answer in {timeout} s: {self.buf[:200]!r}")
                want_w = bool(q) and now >= next_send
                wait = 0.2 if (not q or want_w) else min(0.2, next_send - now)
                rl, wl, _ = select.select([s], [s] if want_w else [], [], wait)
                if rl or (isinstance(s, ssl.SSLSocket) and s.pending()):
                    self._read_some()
                if wl and q:
                    try:
                        n = s.send(q[0][:65536])
                    except (ssl.SSLWantWriteError, ssl.SSLWantReadError, BlockingIOError):
                        n = 0
                    except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
                        q = []                     # the other side stopped reading; its answer may follow
                        continue
                    if n:
                        q[0] = q[0][n:]
                        if not len(q[0]):
                            q.pop(0)
                            next_send = time.monotonic() + delay
        finally:
            try:
                s.setblocking(True)
                s.settimeout(timeout)
            except OSError:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def dial():
    last = None
    for _ in range(40):
        try:
            s = socket.create_connection((ENVOY, ENVOY_PORT), timeout=TIMEOUT)
            break
        except OSError as exc:
            last = exc
            time.sleep(0.5)
    else:
        raise SystemExit(f"cannot reach {ENVOY}:{ENVOY_PORT}: {last}")
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    src, sport = s.getsockname()[:2]
    if src != CLIENT_IP:
        raise SystemExit(f"client address {src} is not the expected {CLIENT_IP}")
    s.sendall(f"PROXY TCP4 {src} {s.getpeername()[0]} {sport} 80\r\n".encode())
    return s


def build(method, target, host, body=None, headers=(), chunks=None, rid=None):
    rid = rid or uuid.uuid4().hex
    h = [f"{method} {target} HTTP/1.1", f"Host: {host}", f"X-E2E-Id: {rid}"]
    h += [f"{k}: {v}" for k, v in headers]
    if chunks is not None:
        h.append("Transfer-Encoding: chunked")
    elif body is not None:
        h.append(f"Content-Length: {len(body)}")
    head = ("\r\n".join(h) + "\r\n\r\n").encode()
    if chunks is not None:
        return [head] + [f"{len(c):x}\r\n".encode() + c + b"\r\n" for c in chunks] + [b"0\r\n\r\n"], rid
    return [head, body or b""], rid


def tunnel(target, sni=None, headers=()):
    """CONNECT target:443 through Envoy, then TLS that must be the bump's (its CA only)."""
    for attempt in range(20):
        s = dial()
        c = Conn(s)
        extra = "".join(f"{k}: {v}\r\n" for k, v in headers)
        r = c.exchange([f"CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\n{extra}\r\n".encode()],
                       no_body_2xx=True)
        if r.status == 200:
            break
        c.close()
        if attempt == 19:
            raise SystemExit(f"CONNECT {target}: {r}")
        time.sleep(1)                   # Envoy resolves tls-bump every 2 s
    assert not c.buf, c.buf[:100]
    ctx = ssl.create_default_context(cafile="/bump-ca.crt")
    t = ctx.wrap_socket(s, server_hostname=sni or target)
    return Conn(t)


def https(host, method, path, body=None, headers=(), chunks=None, delay=0.0, connect=None, sni=None,
          host_header=None, conn=None, connect_headers=()):
    own = conn is None
    c = conn or tunnel(connect or host, sni=sni or host, headers=connect_headers)
    pieces, rid = build(method, path, host_header or host, body, headers, chunks)
    try:
        return c.exchange(pieces, delay=delay, rid=rid)
    finally:
        if own:
            c.close()


def http(host, method, path, body=None, headers=(), chunks=None, delay=0.0, host_header=None, url_host=None):
    """Plain HTTP through the proxy (absolute-form request line, as a browser sends it)."""
    c = Conn(dial())
    pieces, rid = build(method, f"http://{url_host or host}{path}", host_header or host, body, headers, chunks)
    try:
        return c.exchange(pieces, delay=delay, rid=rid)
    finally:
        c.close()


# ------------------------------------------------------------------ what the fakes and Envoy saw

def site_seen(rid):
    return getj(f"{SITE_CTL}/seen?id={rid}")


def site_all():
    return getj(f"{SITE_CTL}/all")


def guard_state():
    return getj(GUARD_CTL)


def guard_counts(st=None):
    st = st or guard_state()
    return sum(row.get(f, 0) for post in st["counters"] for row in post.get("counts", [])
               for f in ("checked", "blocked", "recorded", "cannot_check", "upload_unchecked"))


def guard_streams():
    """Envoy's ext_proc streams to the guard, both listeners, both filters."""
    with urllib.request.urlopen(f"{ENVOY_ADMIN}/stats?filter=ext_proc", timeout=10) as r:
        text = r.read().decode()
    return sum(int(v) for k, v in re.findall(r"^(\S+\.ai_guard_\w+\.streams_started): (\d+)$", text, re.M))


def envoy_stat_sum(pattern):
    with urllib.request.urlopen(f"{ENVOY_ADMIN}/stats", timeout=10) as r:
        text = r.read().decode()
    return sum(int(v) for _, v in re.findall(r"^(\S*" + pattern + r"\S*): (\d+)$", text, re.M))


def envoy_stats(pattern):
    """{name: value} of the Envoy stats whose name matches pattern (re.search)."""
    with urllib.request.urlopen(f"{ENVOY_ADMIN}/stats", timeout=10) as r:
        text = r.read().decode()
    return {k: int(v) for k, v in re.findall(r"^(\S+): (\d+)$", text, re.M) if re.search(pattern, k)}


def stat_delta(before, after):
    return {k: after.get(k, 0) - before.get(k, 0) for k in sorted(set(before) | set(after))
            if after.get(k, 0) != before.get(k, 0)}


GUARD_PATH_STATS = (r"ext_proc\.ai_guard_(open|closed)\.|^cluster\.ai_guard_cluster\.(membership_healthy|lb_healthy_panic|"
                    r"upstream_cx_none_healthy|upstream_rq_total|upstream_rq_200|upstream_cx_total)$")


def settle():
    time.sleep(3.0)      # the guard flushes events and counters every 2 s


def events_after(n_before, want=1, timeout=10.0):
    end = time.monotonic() + timeout
    while True:
        ev = guard_state()["events"]
        if len(ev) >= n_before + want or time.monotonic() > end:
            return ev[n_before:]
        time.sleep(0.3)


def blocked_with(n, r, code, what):
    require(n, r.status == 403, f"{what}: status {r.status}, want 403: {r}")
    try:
        got = r.json()["error"]["code"]
    except (ValueError, KeyError, TypeError):
        fail(n, f"{what}: 403 without the guard's JSON body: {r}")
    require(n, got == code, f"{what}: error.code {got!r}, want {code!r}")
    require(n, (r.header("content-type") or "").startswith("application/json"), f"{what}: content-type {r.header('content-type')}")


def nothing_reached(n, r, what):
    got = site_seen(r.id)
    require(n, not got, f"{what}: the site received {len(got)} request(s)")


def check_event(n, ev, *, app, decision, reason, dest):
    require(n, ev["app"] == app, f"event app {ev['app']!r}, want {app!r}")
    require(n, ev["decision"] == decision and ev["reason"] == reason,
            f"event decision/reason {ev['decision']}/{ev['reason']}, want {decision}/{reason}")
    require(n, ev["dest_host"] == dest, f"event dest_host {ev['dest_host']!r}, want {dest!r}")
    require(n, ev["client_ip"] == CLIENT_IP,
            f"event client_ip {ev['client_ip']!r}, want the client's real address {CLIENT_IP}"
            + (" (the TLS bump's address: R31(a))" if ev["client_ip"].startswith(BUMP_NET) else ""))


# ------------------------------------------------------------------ phase: main

def wait_ready():
    for _ in range(120):
        try:
            getj(f"{CLASSIFY}/ready", 2)
            getj(f"{SITE_CTL}/all", 2)
            st = getj(GUARD_CTL, 2)
            urllib.request.urlopen(f"{ENVOY_ADMIN}/ready", timeout=2).read()
            if st["policy_pulls"] >= 2:          # one per worker
                return st
        except OSError:
            pass
        time.sleep(0.5)
    raise SystemExit("fakes, guard policy pulls or Envoy never came up")


def phase_main():
    st = wait_ready()
    require(0, st["bad_token"] == 0, f"{st['bad_token']} guard calls with a wrong token")
    run_checks(check_1, check_2, check_3, check_4, check_5, check_6, check_7, check_8, check_9, check_10, check_11, check_12, check_13, check_20, check_21, check_22, check_23, check_24,
               check_25, check_26, check_27, check_28, check_29, check_30, check_30b, check_30c)


def check_1():
    """CARD over HTTPS -> 403 card_number, nothing reaches the site; the event has the real client."""
    settle()
    n_ev = len(guard_state()["events"])
    r = https("ai.test", "POST", "/backend-api/conversation", chat(CARD), headers=[("Content-Type", "application/json")])
    blocked_with(1, r, "card_number", "CARD to https://ai.test")
    nothing_reached(1, r, "CARD to https://ai.test")
    new = events_after(n_ev)
    require(1, len(new) == 1, f"{len(new)} new events, want 1: {new}")
    check_event(1, new[0], app="aitest", decision="block", reason="card_number", dest="ai.test")
    ident = new[0]["identity"]
    require(1, ident["source"] == "agent" and ident["hostname"] == "E2E-PC" and ident["os_user"] == "e2e-user",
            f"identity from Redis not used: {ident}")
    rc = https("closed.test", "POST", "/backend-api/conversation", chat(CARD), headers=[("Content-Type", "application/json")])
    blocked_with(1, rc, "card_number", "CARD to https://closed.test")
    nothing_reached(1, rc, "CARD to https://closed.test")
    ok(1, f"CARD to https://ai.test and closed.test -> 403 card_number, sites got nothing, event client_ip {CLIENT_IP} (not {BUMP_NET}x), identity from Redis")


def check_2():
    """Arabic-Indic digits and extra spaces."""
    r = https("ai.test", "POST", "/backend-api/conversation", chat(CARD_AR), headers=[("Content-Type", "application/json")])
    blocked_with(2, r, "card_number", "Arabic-Indic CARD with extra spaces")
    nothing_reached(2, r, "Arabic-Indic CARD")
    ok(2, "CARD in Arabic-Indic digits with extra spaces -> 403")


def check_3():
    """A clean prompt arrives byte for byte (both fail modes)."""
    for host in ("ai.test", "closed.test"):
        body = chat(CLEAN)
        r = https(host, "POST", "/backend-api/conversation", body, headers=[("Content-Type", "application/json")])
        require(3, r.status == 200, f"clean prompt to {host}: {r}")
        got = site_seen(r.id)
        require(3, len(got) == 1, f"{host} received {len(got)} copies")
        require(3, got[0]["sha256"] == hashlib.sha256(body).hexdigest() and got[0]["len"] == len(body),
                f"{host} received {got[0]['len']} bytes, sent {len(body)}; not byte for byte")
    ok(3, "clean prompt -> 200, ai.test and closed.test received it byte for byte")


def check_4():
    """A Luhn number without card context -> recorded, passes."""
    settle()
    n_ev = len(guard_state()["events"])
    r = https("ai.test", "POST", "/backend-api/conversation", chat(RECORD), headers=[("Content-Type", "application/json")])
    require(4, r.status == 200, f"ref 1234567812345670: {r}")
    require(4, len(site_seen(r.id)) == 1, "the site did not receive the recorded prompt")
    events_after(n_ev)                    # the first one, then wait for any extra
    time.sleep(2.5)
    new = guard_state()["events"][n_ev:]
    rec = [e for e in new if e["decision"] == "record"]
    require(4, len(rec) == 1 and len(new) == 1, f"want exactly one record event, got {new}")
    check_event(4, rec[0], app="aitest", decision="record", reason="card_number", dest="ai.test")
    ok(4, "ref 1234567812345670 -> 200, one event decision=record")


def check_5():
    """2 MiB JSON prompt -> cannot check."""
    body = chat(big_prompt(2 * 1024 * 1024))
    r = https("ai.test", "POST", "/backend-api/conversation", body, headers=[("Content-Type", "application/json")])
    blocked_with(5, r, "cannot_check", "2 MiB prompt")
    ok(5, f"{len(body)} byte JSON prompt -> 403 cannot_check")


def check_6():
    """3 MiB multipart upload with a file part -> passes whole."""
    rng = random.Random(6)
    blob = rng.randbytes(3 * 1024 * 1024)
    bnd = "----e2eboundary" + uuid.uuid4().hex
    body = (f"--{bnd}\r\nContent-Disposition: form-data; name=\"prompt\"\r\n\r\nsummarise this file please\r\n"
            f"--{bnd}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"data.bin\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + blob + f"\r\n--{bnd}--\r\n".encode()
    r = https("ai.test", "POST", "/backend-api/files", body, headers=[("Content-Type", f"multipart/form-data; boundary={bnd}")])
    require(6, r.status == 200, f"3 MiB multipart: {r}")
    got = site_seen(r.id)
    require(6, len(got) == 1 and got[0]["len"] == len(body) and got[0]["sha256"] == hashlib.sha256(body).hexdigest(),
            f"ai.test received {[g['len'] for g in got]} bytes, sent {len(body)}")
    ok(6, f"{len(body)} byte multipart upload -> 200, ai.test received all of it")


def check_7():
    """Card in the query string."""
    r = https("ai.test", "GET", "/?q=carte+4111+1111+1111+1111")
    blocked_with(7, r, "card_number", "GET /?q=carte+4111...")
    nothing_reached(7, r, "GET /?q=")
    ok(7, "GET https://ai.test/?q=carte+4111+1111+1111+1111 -> 403")


def check_8():
    """Host spellings, on both chains."""
    for spelled in ("AI.TEST", "ai.test.", "ai.test:443"):
        r = https("ai.test", "POST", "/backend-api/conversation", chat(CARD), host_header=spelled,
                  headers=[("Content-Type", "application/json")])
        blocked_with(8, r, "card_number", f"HTTPS Host {spelled}")
        nothing_reached(8, r, f"HTTPS Host {spelled}")
        r = http("ai.test", "POST", "/backend-api/conversation", chat(CARD), host_header=spelled, url_host=spelled,
                 headers=[("Content-Type", "application/json")])
        blocked_with(8, r, "card_number", f"HTTP Host {spelled}")
        nothing_reached(8, r, f"HTTP Host {spelled}")
    ok(8, "Host AI.TEST, ai.test., ai.test:443 -> 403 each time (HTTPS and HTTP)")


def check_9():
    """CONNECT to a host outside the catalogue, then SNI and Host ai.test."""
    r = https("ai.test", "POST", "/backend-api/conversation", chat(CARD), connect="other.test", sni="ai.test",
              headers=[("Content-Type", "application/json")])
    blocked_with(9, r, "card_number", "CONNECT other.test + SNI/Host ai.test")
    nothing_reached(9, r, "CONNECT other.test + SNI/Host ai.test")
    ok(9, "CONNECT other.test:443 then SNI and Host ai.test -> 403")


def check_10():
    """other.test is not checked."""
    settle()
    s0, c0 = guard_streams(), guard_counts()
    body = chat(CARD)
    r = https("other.test", "POST", "/", body, headers=[("Content-Type", "application/json")])
    require(10, r.status == 200, f"CARD to other.test: {r}")
    got = site_seen(r.id)
    require(10, len(got) == 1 and got[0]["sha256"] == hashlib.sha256(body).hexdigest(), "other.test did not receive the body")
    settle()
    s1, c1 = guard_streams(), guard_counts()
    require(10, s1 == s0, f"guard streams moved {s0} -> {s1}")
    require(10, c1 == c0, f"guard counters moved {c0} -> {c1}")
    ok(10, f"CARD to https://other.test -> 200; guard streams ({s0}) and counters ({c0}) did not move")


def check_11():
    """Client-sent x-amastan-* headers: stripped everywhere, never change the tag."""
    settle()
    n_ev = len(guard_state()["events"])
    s0 = guard_streams()
    hdrs = [("Content-Type", "application/json"), *SPOOF]
    r1 = https("ai.test", "POST", "/backend-api/conversation", chat(CARD), headers=hdrs, connect_headers=SPOOF)
    r2 = http("ai.test", "POST", "/backend-api/conversation", chat(CARD), headers=hdrs)
    blocked_with(11, r1, "card_number", "spoofed headers, HTTPS ai.test")
    blocked_with(11, r2, "card_number", "spoofed headers, HTTP ai.test")
    r3 = https("other.test", "POST", "/", chat(CLEAN), headers=hdrs, connect_headers=SPOOF)
    r4 = http("other.test", "POST", "/", chat(CLEAN), headers=hdrs)
    for r, what in ((r3, "HTTPS"), (r4, "HTTP")):
        require(11, r.status == 200, f"spoofed headers, {what} other.test: {r}")
        require(11, len(site_seen(r.id)) == 1, f"{what} other.test did not receive the clean prompt")
    events_after(n_ev, want=2)
    time.sleep(2.5)
    new = guard_state()["events"][n_ev:]
    require(11, len(new) == 2, f"want 2 events (HTTPS and HTTP ai.test), got {new}")
    for ev in new:
        check_event(11, ev, app="aitest", decision="block", reason="card_number", dest="ai.test")
    require(11, guard_streams() - s0 == 2, f"guard streams +{guard_streams() - s0}, want +2 (other.test must stay untagged)")
    leaked = [(rec["host"], k) for rec in site_all() for k, _ in rec["headers"]
              if k.lower().replace("_", "-").startswith("x-amastan")]
    require(11, not leaked, f"x-amastan headers reached a site: {leaked[:10]}")
    ok(11, f"spoofed x-amastan-* never reached a site (all {len(site_all())} requests so far), tag stayed aitest, "
           f"events carry {CLIENT_IP} on both chains")


def check_12():
    """Chunked, 50 chunks, no Content-Length."""
    body = chat(CARD)
    q, r = divmod(len(body), 50)
    cuts = [i * q + min(i, r) for i in range(51)]
    chunks = [body[cuts[i]:cuts[i + 1]] for i in range(50)]
    require(12, len(chunks) == 50, f"{len(chunks)} chunks")
    r = https("ai.test", "POST", "/backend-api/conversation", headers=[("Content-Type", "application/json")],
              chunks=chunks, delay=0.005)
    blocked_with(12, r, "card_number", "chunked CARD (HTTPS)")
    nothing_reached(12, r, "chunked CARD (HTTPS)")
    r = http("ai.test", "POST", "/backend-api/conversation", headers=[("Content-Type", "application/json")],
             chunks=chunks, delay=0.005)
    blocked_with(12, r, "card_number", "chunked CARD (HTTP)")
    nothing_reached(12, r, "chunked CARD (HTTP)")
    ok(12, "CARD in 50 chunks without Content-Length -> 403 (HTTPS and HTTP)")


def check_13():
    """Plain HTTP API call."""
    r = http("ai.test", "POST", "/v1/chat/completions", openai(CARD), headers=[("Content-Type", "application/json")])
    blocked_with(13, r, "card_number", "POST http://ai.test/v1/chat/completions")
    nothing_reached(13, r, "POST http://ai.test/v1/chat/completions")
    ok(13, "POST http://ai.test/v1/chat/completions with CARD -> 403")


def check_20():
    """Static-asset path: the Wasm bypass must not skip the guard (R31(d))."""
    r = https("ai.test", "GET", "/static/app.js?q=carte+4111+1111+1111+1111")
    blocked_with(20, r, "card_number", "GET /static/app.js?q=carte...")
    nothing_reached(20, r, "GET /static/app.js")
    ok(20, "GET https://ai.test/static/app.js?q=carte+4111+1111+1111+1111 -> 403")


def check_21():
    """Content-Length kept for a small prompt, absent for a chunked one (R15)."""
    body = chat(CLEAN)
    r = https("ai.test", "POST", "/backend-api/conversation", body, headers=[("Content-Type", "application/json")])
    require(21, r.status == 200, f"small prompt: {r}")
    got = site_seen(r.id)
    require(21, len(got) == 1 and got[0]["content_length"] == str(len(body)),
            f"site got content-length {got[0]['content_length'] if got else None!r}, want {len(body)}")
    r = https("ai.test", "POST", "/backend-api/conversation", headers=[("Content-Type", "application/json")],
              chunks=[body[:40], body[40:]])
    require(21, r.status == 200, f"chunked prompt: {r}")
    got = site_seen(r.id)
    require(21, len(got) == 1 and got[0]["content_length"] is None and got[0]["sha256"] == hashlib.sha256(body).hexdigest(),
            f"chunked prompt arrived as {got}")
    ok(21, f"small prompt arrives with Content-Length {len(body)}; chunked prompt arrives without one")


def check_22():
    """A non-GET request with an Upgrade header to an AI host is not a WebSocket handshake (RFC 6455:
    a GET). The Wasm filter answers it with a local 400 before anything is tagged or forwarded (R41)."""
    settle()
    w0, s0 = envoy_stat_sum("swg_ai_ws_unchecked_total"), guard_streams()
    c = tunnel("ai.test")
    pieces, rid = build("POST", "/", "ai.test", chat(CARD), [("Content-Type", "application/json"),
                                                             ("Upgrade", "websocket"), ("Connection", "upgrade")])
    t0 = time.monotonic()
    try:
        r = c.exchange(pieces, rid=rid, timeout=5.0)
    except TimeoutError:
        fail(22, f"POST https://ai.test/ with Upgrade: websocket and CARD: no answer in 5 s "
                 f"(the site received {len(site_seen(rid))} request(s))")
    finally:
        c.close()
    took = time.monotonic() - t0
    require(22, r.status == 400, f"disguised upgrade: status {r.status}, want 400: {r}")
    require(22, r.body.strip() == b"Invalid upgrade request", f"disguised upgrade: body {r.body[:80]!r}")
    nothing_reached(22, r, "POST https://ai.test/ with Upgrade: websocket")
    w1, s1 = envoy_stat_sum("swg_ai_ws_unchecked_total"), guard_streams()
    require(22, w1 == w0, f"Wasm swg_ai_ws_unchecked_total {w0} -> {w1}: the disguised POST was counted as an upgrade")
    require(22, s1 == s0, f"guard streams {s0} -> {s1}: the refused request reached the guard")
    ok(22, f"POST https://ai.test/ with Upgrade: websocket + Connection: upgrade and CARD -> 400 Invalid upgrade request "
           f"in {took:.2f} s; nothing reached the site or the guard; not counted as an unchecked upgrade")


def check_23():
    """An Algerian RIB in its 3-5-10-2 groups -> 403 bank_account, masked, nothing raw to the sidecar."""
    settle()
    n_ev = len(guard_state()["events"])
    r = https("ai.test", "POST", "/backend-api/conversation", chat(RIB_DZ), headers=[("Content-Type", "application/json")])
    blocked_with(23, r, "bank_account", "DZ RIB to https://ai.test")
    nothing_reached(23, r, "DZ RIB to https://ai.test")
    new = events_after(n_ev)
    require(23, len(new) == 1, f"{len(new)} new events, want 1: {new}")
    check_event(23, new[0], app="aitest", decision="block", reason="bank_account", dest="ai.test")
    want = {"type": "dz_rib", "certainty": "near_certain", "count": 1, "capped": False}   # capped: since 9828febc
    require(23, want in new[0]["detectors"], f"detectors {new[0]['detectors']}, want {want} among them")
    require(23, any("001****8938" in s for s in new[0]["masked_samples"]), f"masked samples {new[0]['masked_samples']}")
    ok(23, f"DZ RIB in groups -> 403 bank_account, site got nothing, one block event dz_rib near_certain, sample with 001****8938")


def check_24():
    """A Moroccan RIB with the RIB word -> recorded, passes byte for byte, no card hit from its digits."""
    settle()
    n_ev = len(guard_state()["events"])
    body = chat(RIB_MA)
    r = https("ai.test", "POST", "/backend-api/conversation", body, headers=[("Content-Type", "application/json")])
    require(24, r.status == 200, f"MA RIB: {r}")
    got = site_seen(r.id)
    require(24, len(got) == 1 and got[0]["sha256"] == hashlib.sha256(body).hexdigest() and got[0]["len"] == len(body),
            f"the site did not receive the MA RIB prompt byte for byte: {got}")
    events_after(n_ev)
    time.sleep(2.5)
    new = guard_state()["events"][n_ev:]
    require(24, len(new) == 1, f"want exactly one new event, got {new}")
    check_event(24, new[0], app="aitest", decision="record", reason="bank_account", dest="ai.test")
    want = [{"type": "ma_rib", "certainty": "likely", "count": 1, "capped": False}]
    require(24, new[0]["detectors"] == want, f"detectors {new[0]['detectors']}, want {want}")
    ok(24, "MA RIB with the RIB word -> 200 byte for byte, one record event bank_account, detectors == ma_rib likely x1")


# ------------------------------------------------------------------ Plan 5: live policy, app block, preview, exceptions, drill

def byte_for_byte(n, r, body, what):
    require(n, r.status == 200, f"{what}: {r}")
    got = site_seen(r.id)
    require(n, len(got) == 1 and got[0]["sha256"] == hashlib.sha256(body).hexdigest() and got[0]["len"] == len(body),
            f"{what}: the site did not receive it byte for byte ({[g['len'] for g in got]} bytes, sent {len(body)})")


def one_event(n, n_ev):
    """Exactly one new event (waits for it, then 2.5 s more for any extra)."""
    events_after(n_ev)
    time.sleep(2.5)
    new = guard_state()["events"][n_ev:]
    require(n, len(new) == 1, f"want exactly one new event, got {new}")
    return new[0]


def check_25():
    """Live policy: the fake sets aitest warn_level block and writes ai:policy:version; the guard pulls on the change."""
    r = https("ai.test", "POST", "/backend-api/conversation", chat(REPORT), headers=HDR)
    require(25, r.status == 200, f"before the change, 'rapport confidentiel' (warn level, recorded): {r}")
    t0 = time.monotonic()
    out = postj(f"{GUARD_E2E}/policy", {"apps": {"aitest": {"warn_level": "block"}}})
    require(25, out.get("redis") == "OK", f"the fake did not write ai:policy:version: {out}")
    streak, first, tries = 0, None, 0
    while streak < 4:                      # 4 in a row: requests go to both workers in turn
        tries += 1
        r = https("ai.test", "POST", "/backend-api/conversation", chat(REPORT), headers=HDR)
        took = time.monotonic() - t0
        if r.status == 403:
            blocked_with(25, r, "classification", "'rapport confidentiel' after the change")
            nothing_reached(25, r, "'rapport confidentiel' after the change")
            first = took if first is None else first
            streak += 1
        else:
            require(25, r.status == 200, f"'rapport confidentiel' while the change lands: {r}")
            streak = 0
        require(25, took <= 10, f"{took:.1f} s after the change: {streak} of 4 in a row blocked ({tries} tries)")
        if streak < 4:
            time.sleep(0.2)
    ok(25, f"policy changed (aitest warn_level block; version {out['version']} written to ai:policy:version): "
           f"'rapport confidentiel' -> 403 classification {first:.1f} s after the change, 4 in a row by {took:.1f} s")


def check_26():
    """An app in block mode: refused whole, nothing read, nothing sent."""
    settle()
    n_ev = len(guard_state()["events"])
    r = https("blocked.test", "GET", "/")
    blocked_with(26, r, "app_blocked", "GET https://blocked.test/")
    nothing_reached(26, r, "GET https://blocked.test/")
    ev = one_event(26, n_ev)
    check_event(26, ev, app="blockedtest", decision="block", reason="app_blocked", dest="blocked.test")
    ok(26, "GET https://blocked.test/ (blockedtest, mode block) -> 403 app_blocked, the site got nothing, one block event")


def check_27():
    """A keyword rule in preview: the request passes untouched; the event says what the rule would do."""
    settle()
    n_ev = len(guard_state()["events"])
    body = chat(ATLAS)
    r = https("ai.test", "POST", "/backend-api/conversation", body, headers=HDR)
    byte_for_byte(27, r, body, "'Projet ATLAS' (kw_0a1b2c3d in preview)")
    ev = one_event(27, n_ev)
    want = {"app": "aitest", "mode": "preview", "decision": "allow", "would": "block", "rules": ["kw_0a1b2c3d"],
            "rules_block": ["kw_0a1b2c3d"], "rules_record": [], "exception": None, "client_ip": CLIENT_IP}
    got = {k: ev[k] for k in want}
    require(27, got == want, f"preview event {got}, want {want}")
    ok(27, f"'Projet ATLAS' -> 200 byte for byte; one event mode preview, decision allow, would block "
           f"(aitest warn_level block), rules {ev['rules']}, rules_block {ev['rules_block']}, reason {ev['reason']}")


def set_identity(raw):
    """The heartbeat IP -> PC record for the client (None deletes it); returns the old one."""
    return postj(f"{GUARD_E2E}/identity", {"ip": CLIENT_IP, "raw": raw})["old"]


def check_28():
    """An exception by user (ex_0a1b2c3d: it.admin, classification) loosens a warn-level block, never for a shared address."""
    old = set_identity(json.dumps(IT_ADMIN))
    try:
        settle()
        n_ev = len(guard_state()["events"])
        body = chat(CONFIDENTIAL)
        r = https("ai.test", "POST", "/backend-api/conversation", body, headers=HDR)
        byte_for_byte(28, r, body, "'confidentiel' from CORP\\it.admin on PC-IT-01 (warn_level block, excepted)")
        ev = one_event(28, n_ev)
        check_event(28, ev, app="aitest", decision="allow", reason="classification", dest="ai.test")
        require(28, ev["exception"] == "ex_0a1b2c3d" and ev["mode"] == "enforce",
                f"event exception {ev['exception']!r} mode {ev['mode']!r}, want ex_0a1b2c3d / enforce")
        ident = ev["identity"]
        require(28, ident["source"] == "agent" and ident["hostname"] == "PC-IT-01" and ident["os_user"] == "CORP\\it.admin",
                f"event identity {ident}")
        set_identity(json.dumps({**IT_ADMIN, "shared_until": time.time() + 600}))
        n_ev = len(guard_state()["events"])
        r = https("ai.test", "POST", "/backend-api/conversation", chat(CONFIDENTIAL), headers=HDR)
        blocked_with(28, r, "classification", "'confidentiel' from it.admin on an address marked shared")
        nothing_reached(28, r, "'confidentiel' from a shared address")
        ev = one_event(28, n_ev)
        check_event(28, ev, app="aitest", decision="block", reason="classification", dest="ai.test")
        require(28, ev["exception"] is None, f"a shared address was excepted: {ev['exception']!r}")
    finally:
        set_identity(old)
    ok(28, "source_by_ip -> PC-IT-01 / CORP\\it.admin: 'confidentiel' -> 200, event decision allow, exception ex_0a1b2c3d; "
           "shared_until in the future: 403 classification, no exception")


def check_29():
    """A verified drill marker: checked like any request, then the loopback sink, never the site; not counted."""
    settle()
    st = guard_state()
    n_ev, c0, s0 = len(st["events"]), guard_counts(st), guard_streams()
    r = https("ai.test", "POST", DRILL_PATH, chat(CARD), headers=HDR + [("amastan-drill", marker())])
    blocked_with(29, r, "card_number", "valid marker + CARD")
    nothing_reached(29, r, "valid marker + CARD")
    ev = events_after(n_ev)
    require(29, len(ev) == 1, f"{len(ev)} new events, want 1: {ev}")
    check_event(29, ev[0], app="aitest", decision="block", reason="card_number", dest="ai.test")
    require(29, ev[0]["drill"] is True, f"the drill block event has drill {ev[0]['drill']!r}")
    controls = [("HTTPS", https), ("HTTP", http)]
    for chain, send in controls:
        r = send("ai.test", "POST", DRILL_PATH, chat(CLEAN), headers=HDR + [("amastan-drill", marker())])
        require(29, r.status == 200 and r.body == SINK_BODY, f"valid marker + control ({chain}): {r}, want 200 amastan-drill-sink")
        nothing_reached(29, r, f"valid marker + control ({chain})")
    settle()
    st = guard_state()
    c1, s1 = guard_counts(st), guard_streams()
    require(29, s1 - s0 == 1 + len(controls), f"guard streams +{s1 - s0}, want +{1 + len(controls)}: a drill request skipped the guard")
    require(29, c1 == c0, f"guard counters moved {c0} -> {c1}: a drill was counted as usage")
    require(29, len(st["events"]) == n_ev + 1, f"{len(st['events']) - n_ev} new events, want 1 (the controls pass without one)")
    ok(29, "valid marker + CARD -> 403 card_number, event drill true, the site got nothing; valid marker + control -> "
           f"200 amastan-drill-sink over HTTPS and HTTP, the site got nothing; the guard checked all {s1 - s0}; counters unchanged ({c0})")


def check_30():
    """An unverified marker on a tagged request: refused by the Wasm filter, never forwarded (Task 9b, spec 13.2)."""
    settle()
    n_ev, s0 = len(guard_state()["events"]), guard_streams()
    cases = (("forged marker (MAC changed) + control", marker(forge=True), CLEAN, https),
             ("expired marker (ts - 400) + control", marker(age=400), CLEAN, https),
             ("forged marker + CARD", marker(forge=True), CARD, https),
             ("forged marker + control over plain HTTP", marker(forge=True), CLEAN, http))
    for what, m, text, send in cases:
        r = send("ai.test", "POST", DRILL_PATH, chat(text), headers=HDR + [("amastan-drill", m)])
        require(30, r.status == 403, f"{what}: {r}, want 403")
        require(30, (r.header("x-amastan-drill") or "").strip().lower() == "refused",
                f"{what}: x-amastan-drill {r.header('x-amastan-drill')!r}, want refused")
        require(30, r.body.strip() == REFUSED_BODY, f"{what}: body {r.body[:80]!r}, want amastan-drill-refused")
        nothing_reached(30, r, what)
    settle()
    require(30, guard_streams() == s0, f"guard streams {s0} -> {guard_streams()}: a refused marker reached the guard")
    require(30, len(guard_state()["events"]) == n_ev, "a refused marker wrote an event")
    leaked = [(rec["host"], k) for rec in site_all() for k, _ in rec["headers"]
              if k.lower().replace("_", "-") in ("amastan-drill", "x-amastan-drill")]
    require(30, not leaked, f"a drill header reached a site: {leaked[:5]}")
    ok(30, "forged marker + control, expired marker + control, forged marker + CARD (HTTPS) and forged marker + control "
           "(HTTP) -> 403 x-amastan-drill: refused, amastan-drill-refused; the site and the guard got nothing; no drill "
           f"header ever reached a site ({len(site_all())} requests so far)")


def check_30b():
    """No marker at all: an ordinary tagged request, checked and forwarded (the no-header path is never refused)."""
    s0 = guard_streams()
    body = chat(CLEAN)
    r = https("ai.test", "POST", "/backend-api/conversation", body, headers=HDR)
    byte_for_byte("30b", r, body, "a tagged request with no marker")
    require("30b", r.header("x-amastan-drill") is None, f"x-amastan-drill {r.header('x-amastan-drill')!r} on a request with no marker")
    require("30b", guard_streams() - s0 == 1, f"guard streams +{guard_streams() - s0}, want +1")
    ok("30b", "tagged request to ai.test with no marker -> 200, checked by the guard, the site received it byte for byte")


def check_30c():
    """A drill marker on an untagged request (other.test is not a catalogue AI app): refused by the Wasm filter,
    verified or not, never forwarded (final wave, spec 13.2: the drill twin routes exist only for tagged traffic)."""
    settle()
    n_seen, s0 = len(site_all()), guard_streams()
    cases = (("verified marker for other.test + control (HTTPS)", marker("other.test"), https),
             ("verified marker for other.test + control (HTTP)", marker("other.test"), http),
             ("forged marker + control (HTTPS)", marker("other.test", forge=True), https),
             ("marker signed for ai.test + control (HTTP)", marker(), http))
    for what, m, send in cases:
        r = send("other.test", "POST", DRILL_PATH, chat(CLEAN), headers=HDR + [("amastan-drill", m)])
        require("30c", r.status == 403, f"{what}: {r}, want 403")
        require("30c", (r.header("x-amastan-drill") or "").strip().lower() == "refused",
                f"{what}: x-amastan-drill {r.header('x-amastan-drill')!r}, want refused")
        require("30c", r.body.strip() == REFUSED_BODY, f"{what}: body {r.body[:80]!r}, want amastan-drill-refused")
        nothing_reached("30c", r, what)
    settle()
    require("30c", len(site_all()) == n_seen, f"the site got {len(site_all()) - n_seen} request(s) with a refused marker")
    require("30c", guard_streams() == s0, f"guard streams {s0} -> {guard_streams()}: an untagged request reached the guard")
    ok("30c", "untagged other.test with a verified marker (HTTPS, HTTP), a forged one and one signed for ai.test -> 403 "
              "x-amastan-drill: refused, amastan-drill-refused; the site and the guard got nothing")


# ------------------------------------------------------------------ phase: down / up

def phase_down():
    run_checks(check_15, check_31)


def check_15():
    hdr = [("Content-Type", "application/json")]
    r1 = https("ai.test", "POST", "/backend-api/conversation", chat(CLEAN), headers=hdr)
    r2 = https("ai.test", "POST", "/backend-api/conversation", chat(CARD), headers=hdr)
    for r, what in ((r1, "clean"), (r2, "CARD")):
        require(15, r.status == 200, f"guard down, {what} to ai.test (open): {r}")
        require(15, len(site_seen(r.id)) == 1, f"guard down, {what} to ai.test did not arrive")
    r3 = https("closed.test", "POST", "/backend-api/conversation", chat(CARD), headers=hdr)
    require(15, 500 <= r3.status < 600, f"guard down, CARD to closed.test: {r3}, want a 5xx refusal")
    nothing_reached(15, r3, "guard down, CARD to closed.test")
    ok(15, f"guard stopped: ai.test clean and CARD -> 200 (fail-open); closed.test -> {r3.status}, nothing received")


def _ai_test_until(n, t0, *, refused, limit):
    """Clean prompts to ai.test (guard stopped) every second until 3 in a row are refused (5xx, nothing received) or,
    refused=False, pass (200, received). Before that the other answer is the only one allowed. (first, last, tries)."""
    streak, first, tries = 0, None, 0
    while True:
        tries += 1
        r = https("ai.test", "POST", "/backend-api/conversation", chat(CLEAN), headers=HDR)
        took = time.monotonic() - t0
        got = site_seen(r.id)
        is_refused, is_passed = 500 <= r.status < 600, r.status == 200 and len(got) == 1
        require(n, is_refused or is_passed, f"guard stopped, ai.test: {r}, the site received {len(got)}")
        require(n, not (is_refused and got), f"refused ({r.status}) but the site received it")
        if is_refused == refused:
            first = took if first is None else first
            streak += 1
        else:
            streak = 0
        if streak == 3:
            return first, took, tries, r.status
        require(n, took <= limit, f"{took:.0f} s after the bundle change ai.test is still "
                                  f"{'passed' if refused else 'refused'} ({tries} tries, {streak} in a row)")
        time.sleep(1.0)


def check_31():
    """Live fail mode through the Wasm bundle refresh (60 s): aitest closed -> refused with the guard down; open again
    -> passes again (check 16 needs it open)."""
    t0 = time.monotonic()
    b = postj(BUNDLE_CTL, {"fail_mode": {"aitest": "closed"}})
    require(31, {a["id"]: a["fail_mode"] for a in b["ai_guard"]["apps"]}.get("aitest") == "closed", f"bundle fake: {b}")
    f0 = b["fetches"]
    first, took, tries, status = _ai_test_until(31, t0, refused=True, limit=75)
    t1 = time.monotonic()
    b = postj(BUNDLE_CTL, {"fail_mode": {"aitest": "open"}})
    back, took2, _, _ = _ai_test_until(31, t1, refused=False, limit=75)
    fetches = getj(BUNDLE_CTL)["fetches"]
    ok(31, f"bundle switched aitest to closed, guard stopped: ai.test refused ({status}) {first:.0f} s later, 3 in a row "
           f"by {took:.0f} s, nothing reached the site; switched back to open: passes again after {back:.0f} s "
           f"({fetches - f0} bundle fetches meanwhile, {fetches} in all)")


def phase_up(t_start):
    run_checks(lambda: check_16(t_start), check_17, check_18)


HDR = [("Content-Type", "application/json")]


def check_16(t_start):
    hdr = HDR
    tries = 0
    while True:
        tries += 1
        r = https("ai.test", "POST", "/backend-api/conversation", chat(CARD), headers=hdr)
        elapsed = time.time() - t_start
        if r.status == 403:
            blocked_with(16, r, "card_number", "after the guard restart")
            break
        require(16, r.status == 200, f"while the guard starts: {r}")
        require(16, elapsed < 10, f"still not checked {elapsed:.1f} s after the guard started ({tries} tries)")
        time.sleep(0.25)
    require(16, elapsed <= 10, f"checked again only after {elapsed:.1f} s")
    ok(16, f"guard started again, Envoy untouched: CARD -> 403 after {elapsed:.1f} s ({tries} tries)")


def check_17():
    """Latency: 200 clean 32 KB prompts to ai.test (checked) and 200 to other.test (not checked), each on
    one kept-alive tunnel. Every ai.test request must reach the guard (one ext_proc stream each), no
    other.test request may, and a CARD at the end of the same ai.test connection must still be blocked."""
    hdr = HDR + [("Connection", "keep-alive")]
    body = chat(big_prompt(32 * 1024, seed=17))
    conns = {h: tunnel(h) for h in ("ai.test", "other.test")}
    times = {"ai.test": [], "other.test": []}
    sent = {"ai.test": 0, "other.test": 0}
    reconnects = {"ai.test": 0, "other.test": 0}

    def one(host, keep, payload=body, want=200):
        c = conns[host]
        if not c.usable:
            c.close()
            c = conns[host] = tunnel(host)
            reconnects[host] += 1
        t0 = time.perf_counter()
        r = https(host, "POST", "/backend-api/conversation", payload, headers=hdr, conn=c)
        dt = (time.perf_counter() - t0) * 1000
        sent[host] += 1
        require(17, r.status == want, f"{host}: {r}, want {want}")
        if keep:
            times[host].append(dt)
        return r

    s0 = guard_streams()
    for _ in range(5):
        one("other.test", False)
    s1 = guard_streams()
    require(17, s1 == s0, f"5 other.test requests opened {s1 - s0} guard streams, want 0")
    for _ in range(5):
        one("ai.test", False)
    s2 = guard_streams()
    require(17, s2 - s1 == 5, f"5 ai.test requests opened {s2 - s1} guard streams, want 5")
    for _ in range(200):
        one("ai.test", True)
        one("other.test", True)
    s3 = guard_streams()
    require(17, s3 - s2 == 200, f"200 ai.test + 200 other.test requests opened {s3 - s2} guard streams, want 200")
    require(17, reconnects["ai.test"] == 0, f"the ai.test tunnel was reopened {reconnects['ai.test']} times")
    r = one("ai.test", False, payload=chat(CARD), want=403)
    blocked_with(17, r, "card_number", "CARD at the end of the kept-alive ai.test connection")
    nothing_reached(17, r, "CARD at the end of the kept-alive ai.test connection")
    s4 = guard_streams()
    require(17, s4 - s3 == 1, f"the final CARD opened {s4 - s3} guard streams, want 1")
    for c in conns.values():
        c.close()

    def p95(v):
        v = sorted(v)
        return v[int(round(0.95 * (len(v) - 1)))]

    pa, po = p95(times["ai.test"]), p95(times["other.test"])
    print(f"latency p95 ai.test {pa:.1f} ms, other.test {po:.1f} ms, difference {pa - po:.1f} ms "
          f"(median {sorted(times['ai.test'])[100]:.1f} / {sorted(times['other.test'])[100]:.1f} ms)", flush=True)
    require(17, len(times["ai.test"]) == 200 and len(times["other.test"]) == 200, "missing samples")
    require(17, pa - po <= 50, f"p95 difference {pa - po:.1f} ms > 50 ms")
    ok(17, f"200+200 32 KB prompts: p95 ai.test {pa:.1f} ms, other.test {po:.1f} ms (difference {pa - po:.1f} ms <= 50); "
           f"guard streams +{s4 - s1} for {sent['ai.test']} ai.test requests, +0 for {sent['other.test']} other.test; "
           f"final CARD on the same kept-alive ai.test connection -> 403")


def check_18():
    """WebSocket upgrade to ai.test: untagged, the guard never sees it."""
    settle()
    s0, c0 = guard_streams(), guard_counts()
    w0 = envoy_stat_sum("swg_ai_ws_unchecked_total")
    c = tunnel("ai.test")
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    pieces, rid = build("GET", "/ws", "ai.test", headers=[("Upgrade", "websocket"), ("Connection", "Upgrade"),
                                                          ("Sec-WebSocket-Key", key), ("Sec-WebSocket-Version", "13")])
    r = c.exchange(pieces, rid=rid)
    require(18, r.status == 101, f"WebSocket upgrade: {r}")
    mask, payload = b"\x01\x02\x03\x04", b"hello-ws"
    frame = bytes([0x81, 0x80 | len(payload)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    c.sock.sendall(frame)
    c.sock.settimeout(10)
    data = c.buf
    while len(data) < 2 + len(payload):
        chunk = c.sock.recv(4096)
        if not chunk:
            break
        data += chunk
    c.close()
    require(18, data[2:2 + len(payload)] == payload, f"no echo through the upgrade: {data[:40]!r}")
    require(18, len(site_seen(rid)) == 1, "the site did not record the upgrade")
    settle()
    s1, c1 = guard_streams(), guard_counts()
    require(18, s1 == s0 and c1 == c0, f"guard streams {s0}->{s1}, counters {c0}->{c1}: the upgrade was tagged")
    w1 = envoy_stat_sum("swg_ai_ws_unchecked_total")
    require(18, w1 - w0 == 1, f"Wasm swg_ai_ws_unchecked_total {w0} -> {w1}, want +1 (an AI-host upgrade, counted, not tagged)")
    ok(18, "WebSocket upgrade to ai.test -> 101 from the site, echo works; guard streams and counters did not move; "
           "Wasm swg_ai_ws_unchecked_total +1")


# ------------------------------------------------------------------ phase: no policy

def phase_nopolicy_arm():
    out = postj(f"{GUARD_E2E}/policy", {"status": 503})
    if out.get("status") != 503:
        raise SystemExit(f"the guard's fake did not switch its policy route to 503: {out}")
    print("the guard's policy route answers 503 from now on", flush=True)


def phase_nopolicy():
    run_checks(check_32)


def check_32():
    """The guard restarted while the policy route answers 503 and AI_GUARD_CATALOGUE_PATH names a missing file: no
    policy at all, so NOT_SERVING. Closed apps are refused, open apps pass unchecked, by Envoy's fail modes. When the
    policy answers again (5 s retry), checking is back within 10 s."""
    end = time.monotonic() + 20
    while (healthy := envoy_stat_sum(r"ai_guard_cluster\.membership_healthy")) != 0:
        require(32, time.monotonic() < end, f"Envoy still counts {healthy} guard workers healthy 20 s into a start with no policy")
        time.sleep(0.5)
    require(32, guard_state()["policy_refused"] > 0, "the restarted guard never asked for its policy")
    e0 = envoy_stats(GUARD_PATH_STATS)
    rc = https("closed.test", "POST", "/backend-api/conversation", chat(CARD), headers=HDR)
    got_c = site_seen(rc.id)
    e1 = envoy_stats(GUARD_PATH_STATS)
    body = chat(CARD)
    ra = https("ai.test", "POST", "/backend-api/conversation", body, headers=HDR)
    got_a = site_seen(ra.id)
    e2 = envoy_stats(GUARD_PATH_STATS)
    seen = (f"(Envoy membership_healthy {e0.get('cluster.ai_guard_cluster.membership_healthy')}; Envoy stats moved by the "
            f"closed.test request: {stat_delta(e0, e1)}; by the ai.test request: {stat_delta(e1, e2)})")
    problems = []           # both halves are always run: a failure in the first must not hide the second's result
    if not (500 <= rc.status < 600 and not got_c):
        problems.append(f"no policy: CARD to closed.test (fail closed) -> {rc}, the site received {len(got_c)}; want a "
                        f"5xx refusal and nothing received {seen}")
    if not (ra.status == 200 and len(got_a) == 1 and got_a[0]["sha256"] == hashlib.sha256(body).hexdigest()):
        problems.append(f"no policy: CARD to ai.test (fail open) -> {ra}, the site received {len(got_a)}; want it passed "
                        f"unchecked {seen}")
    t0 = time.monotonic()
    postj(f"{GUARD_E2E}/policy", {"status": 200})
    tries = 0
    try:
        while True:
            tries += 1
            r = https("ai.test", "POST", "/backend-api/conversation", chat(CARD), headers=HDR)
            took = time.monotonic() - t0
            if r.status == 403:
                blocked_with(32, r, "card_number", "CARD once the policy answers again")
                nothing_reached(32, r, "CARD once the policy answers again")
                break
            require(32, r.status == 200, f"while the guard gets its policy: {r}")
            require(32, took < 10, f"CARD still passes {took:.1f} s after the policy answers again ({tries} tries)")
            time.sleep(0.25)
        back = f"policy answers again: CARD -> 403 after {took:.1f} s ({tries} tries)"
    except CheckFailed as exc:
        problems.append(str(exc).removeprefix("FAIL 32: "))
        back = None
    if problems:
        fail(32, "; ".join(problems) + (f" [{back}]" if back else ""))
    ok(32, f"guard started with no policy (503, no catalogue file): Envoy marks it unhealthy; closed.test -> {rc.status}, "
           f"nothing received; ai.test -> 200, passed unchecked {seen}; {back}")


# ------------------------------------------------------------------ phase: final

def _digits_only(s):
    out = []
    for ch in s:
        d = unicodedata.decimal(ch, None)
        if d is not None:
            out.append(str(d))
    return "".join(out)


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def phase_final():
    run_checks(check_14)


def check_14():
    settle()
    st = guard_state()
    require(14, not st["invalid"], f"{len(st['invalid'])} events the sidecar would refuse: {st['invalid'][:2]}")
    require(14, st["bad_token"] == 0, f"{st['bad_token']} guard calls with a wrong token")
    require(14, st["heartbeats"] and all(h["workers"] == 2 for h in st["heartbeats"]), f"heartbeats: {st['heartbeats'][:2]}")
    raws = st["raw"]
    require(14, raws and st["events"], "the guard's sidecar received no bodies")
    forms = ("4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111",
             DZ_RIB, f"{DZ_RIB[:3]} {DZ_RIB[3:8]} {DZ_RIB[8:18]} {DZ_RIB[18:]}", "0123456789", MA_RIB, "0000123456789012")
    for raw in raws:
        body = raw["body"]
        try:
            values = list(_strings(json.loads(body)))
        except ValueError:
            values = [body]
        for t in [body, *values]:
            for f in forms:
                require(14, f not in t, f"full card number {f!r} in a body sent to {raw['path']}")
            low = t.lower()
            leaked = [w for w in FAR_WORDS if w in low]
            require(14, not leaked, f"prompt words {leaked} (> 40 chars from any match) in a body sent to {raw['path']}")
        for t in values:                  # each JSON string: any script of digits, any separators
            require(14, "4111111111111111" not in _digits_only(t),
                    f"card digits in a value sent to {raw['path']}: {t[:120]!r}")
            for rib in (DZ_RIB, MA_RIB):
                require(14, rib not in _digits_only(t), f"RIB digits in a value sent to {raw['path']}: {t[:120]!r}")
    samples = [s for ev in st["events"] for s in ev["masked_samples"]]
    require(14, any(re.search(r"4111\*+1111", s) for s in samples), f"no masked card sample: {samples[:5]}")
    # The leak-drill key and markers: never in a body to the sidecar, never at a site (never printed here either).
    key = drill_key().hex()
    for raw in raws:
        require(14, key not in raw["body"].lower(), f"the drill key is in a body sent to {raw['path']}")
        require(14, not MARKER_RE.search(raw["body"]), f"a drill marker is in a body sent to {raw['path']}")
    sites = site_all()
    for rec in sites:
        for k, v in rec["headers"]:
            require(14, key not in v.lower() and not MARKER_RE.search(v), f"a drill key or marker reached {rec['host']} in {k}")
        require(14, DRILL_PATH not in rec["path"], f"a drill request reached {rec['host']}: {rec['method']} {rec['path']}")
    drills = sum(1 for ev in st["events"] if ev["drill"])
    ok(14, f"{len(raws)} bodies to the guard's sidecar ({len(st['events'])} events, {drills} drill): no card number in any form, "
           f"no prompt word > 40 chars from the card ({', '.join(FAR_WORDS)}), no drill key, no drill marker; "
           f"no drill key, marker or {DRILL_PATH} request at a site ({len(sites)} requests); "
           f"masked samples like {next(s for s in samples if re.search(r'4111[*]+1111', s))!r}")


if __name__ == "__main__":
    try:
        {"main": phase_main, "down": phase_down, "final": phase_final, "nopolicy-arm": phase_nopolicy_arm,
         "nopolicy": phase_nopolicy}.get(PHASE, lambda: phase_up(float(sys.argv[3])))()
    except CheckFailed as exc:
        print(exc, flush=True)
        sys.exit(1)
    if FAILED:
        print(f"{len(FAILED)} check(s) failed in phase {PHASE}", flush=True)
        sys.exit(1)

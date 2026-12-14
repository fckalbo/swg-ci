"""Check 29b: the sidecar's own leak-drill runner against the harness's real Envoy, Wasm filter and guard.

run.sh runs this in a local amastan/sidecar image (for its Python packages: httpx, pydantic, ...) with this
branch's sidecar/ mounted read-only at /src. sidecar/app/ai_pack/drill.run_drill builds and sends every request
itself: the marker, the headers, the bodies (JSON and octet-stream, sized and chunked), HTTPS through the TLS bump
and plain HTTP, every route the prompts file lists, with Envoy :80 as its proxy. Only its two store reads are
replaced (there is no MongoDB here): the appliance id and the chain's reader versions. A local relay puts the
PROXY v1 header in front, as HAProxy does in front of Envoy.

The drill gets the guard's policy as the guard's fake serves it, reduced to one app (aitest). Holds when the report
is ok (nothing leaked, no route failed), every sensitive payload was blocked with its own reason on every route,
every control reached the sink, no site received a drill request, and the guard wrote a drill event for each
block. Prints "ok 29b: ..." or "FAIL 29b: ..."; never the key, a marker or a payload.
"""
import asyncio
import collections
import json
import socket
import sys
import threading
import time
import urllib.request

sys.path.insert(0, "/src")
from app.ai_pack import drill  # noqa: E402  (this branch's code, mounted)

ENVOY = ("envoy-a", 80)
SITE_CTL = "http://site-ctl:8081"
GUARD_E2E = "http://guard-sidecar:8000/__e2e"
APP = "aitest"
SRC = {}


def getj(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.load(r)


def fail(msg):
    print(f"FAIL 29b: {msg}", flush=True)
    sys.exit(1)


def _copy(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _relay_one(c):
    with c, socket.create_connection(ENVOY, timeout=30) as u:
        src, sport = u.getsockname()[:2]
        SRC["ip"] = src
        u.sendall(f"PROXY TCP4 {src} {u.getpeername()[0]} {sport} 80\r\n".encode())
        t = threading.Thread(target=_copy, args=(u, c), daemon=True)
        t.start()
        _copy(c, u)
        t.join(60)


def relay():
    """127.0.0.1:<port> -> envoy-a:80 with a PROXY v1 line first; returns the port."""
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(64)

    def serve():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=_relay_one, args=(c,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return ls.getsockname()[1]


async def _no_appliance():
    return None


async def _no_reader_versions(start, end):
    return []


def main():
    with open("/drill.key", encoding="ascii") as f:
        key = drill.key_from_config(f.read())
    policy = getj(f"{GUARD_E2E}/policy")
    policy["apps"] = [a for a in policy["apps"] if a["id"] == APP]
    prompts = drill.load_prompts()
    drill._appliance = _no_appliance                  # the two store reads: no MongoDB in the harness
    drill._reader_versions = _no_reader_versions
    port = relay()
    n_ev = len(getj(f"{GUARD_E2E}/seen")["events"])
    t0 = time.time()
    report = asyncio.run(drill.run_drill(policy=policy, key=key, proxy=f"http://127.0.0.1:{port}",
                                         ca_file="/bump-ca.crt", inspected=lambda host: True, prompts=prompts))
    rows = report["results"]
    brief = [{k: r.get(k) for k in ("route", "payload", "level", "expect", "got", "reason", "status", "ok")} for r in rows]
    s = report["summary"]
    if report.get("error") or not s["ok"] or s["leaked"] or s["route_failures"]:
        fail(f"drill report not ok: summary {s}, error {report.get('error')!r}, results {brief}")
    reasons = {p["id"]: p.get("reason") for p in prompts["payloads"]}
    raw = set(prompts.get("raw_payloads") or ())
    sensitive = [p for p, r in reasons.items() if r]
    want = collections.Counter()
    for route in prompts["routes"]:
        for p, reason in reasons.items():
            for level in ("universal", "raw") if p in raw else ("universal",):
                want[(route, p, level, "blocked" if reason else "reached_sink", reason)] += 1
    got = collections.Counter((r["route"], r["payload"], r["level"], r["got"], r.get("reason")) for r in rows)
    if got != want:
        fail(f"drill rows {sorted(got.items())}, want {sorted(want.items())}")
    drill_paths = [(r["host"], r["path"]) for r in getj(f"{SITE_CTL}/all") if drill.DRILL_PATH in r["path"]]
    if drill_paths:
        fail(f"a site received drill requests: {drill_paths[:5]}")
    blocks = sum(n for k, n in want.items() if k[3] == "blocked")
    end = time.monotonic() + 10
    while True:
        evs = [e for e in getj(f"{GUARD_E2E}/seen")["events"][n_ev:] if e["client_ip"] == SRC.get("ip")]
        if len(evs) >= blocks or time.monotonic() > end:
            break
        time.sleep(0.5)
    ev_reasons = collections.Counter(e["reason"] for e in evs)
    want_reasons = collections.Counter(k[4] for k, n in want.items() for _ in range(n) if k[3] == "blocked")
    if (len(evs) != blocks or not all(e["drill"] and e["decision"] == "block" and e["app"] == APP and e["ts"] >= t0 - 1
                                      for e in evs) or ev_reasons != want_reasons):
        fail(f"guard events for the drill: {len(evs)} ({dict(ev_reasons)}, drill flags {[e['drill'] for e in evs]}), "
             f"want {blocks} drill block events ({dict(want_reasons)})")
    controls = sum(n for k, n in want.items() if k[3] == "reached_sink")
    print(f"ok 29b: the sidecar's run_drill (this branch) through Envoy: {s['sent']} requests on routes "
          f"{', '.join(prompts['routes'])}: {s['caught']} caught with their own reason ({', '.join(sensitive)}; card also "
          f"raw), {controls} controls reached the sink, 0 leaked, 0 route failures; no site got a drill request; "
          f"{len(evs)} guard events, all drill true", flush=True)


if __name__ == "__main__":
    main()

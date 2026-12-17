"""The leak drill runner: cases, marker, classification, the signed report, one run at a time, the hourly gate.

No network: every request goes through httpx.MockTransport. Payloads are published test values."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import re

import httpx
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, PublicFormat, load_pem_public_key,
)
from fastapi import FastAPI

from sidecar.app import admin_rate_limit, config, database, rbac
from sidecar.app.ai_pack import admin_routes, ai_chain, drill, gate, tasks
from sidecar.app.ai_pack.drill import DrillCase, drill_cases, load_prompts, make_marker, report_bytes, run_drill
from sidecar.app.auth import Identity
from sidecar.app.licensing.identity import BoxIdentity
from sidecar.tests.test_ai_pack_admin_routes import AuditColl, Meta

P = "/api/v1/ai-guard"
KEY = bytes.fromhex("0f" * 32)
APPS = {"chatgpt": ["chatgpt.com", "*.chatgpt.com"], "claude": ["claude.ai"], "deepseek": ["chat.deepseek.com"],
        "poe": ["poe.com"]}
SINK = b"amastan-drill-sink"


def pol(**modes):
    return {"version": "v-test", "apps": [{"id": a, "mode": m, "hosts": list(APPS[a])} for a, m in modes.items()]}


def _guard_403(code):
    return httpx.Response(403, json={"error": {"type": "amastan_blocked", "code": code, "message": "x"}})


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _text_of(request: httpx.Request) -> str:
    body = request.content.decode()
    try:
        return json.loads(body)["messages"][0]["content"]
    except ValueError:
        return body


def _payload_id(request) -> str:
    t = _text_of(request)
    for p in load_prompts()["payloads"]:
        if p["text"] == t:
            return p["id"]
    raise AssertionError("unknown payload")


def _is_valid_request(request: httpx.Request) -> None:
    assert request.method == "POST" and request.url.path == "/amastan-drill"
    assert request.headers["user-agent"] == "amastan-drill/1"
    m = re.fullmatch(r"v1\.(\d+)\.([0-9a-f]{16})\.([0-9a-f]{64})", request.headers["amastan-drill"])
    assert m
    assert make_marker(KEY, request.url.host, now=int(m[1]), nonce=m[2]) == request.headers["amastan-drill"]


@pytest.fixture
def box():
    key = Ed25519PrivateKey.generate()
    return BoxIdentity(
        deployment_id="dep-0123456789abcdef",
        private_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        public_pem=key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        created_at=1)


class Cursor:
    def __init__(self, docs):
        self.docs = docs

    def sort(self, field, direction):
        self.docs = sorted(self.docs, key=lambda d: d.get(field) or 0, reverse=direction == -1)
        return self

    def skip(self, n):
        self.docs = self.docs[n:]
        return self

    def limit(self, n):
        self.docs = self.docs[:n]
        return self

    async def to_list(self, length=None):
        return copy.deepcopy(self.docs)


class Runs:
    def __init__(self):
        self.docs = []

    async def insert_one(self, doc):
        self.docs.append(copy.deepcopy(doc))

    def find(self, flt=None, proj=None):
        docs = copy.deepcopy(self.docs)
        for d in docs:
            for k, v in (proj or {}).items():
                if v == 0:
                    d.pop(k, None)
        return Cursor(docs)

    async def find_one(self, flt):
        return next((copy.deepcopy(d) for d in self.docs if d["_id"] == flt["_id"]), None)

    async def delete_many(self, flt):
        ids = set(flt["_id"]["$in"])
        self.docs = [d for d in self.docs if d["_id"] not in ids]


class Chain:
    def __init__(self):
        self.docs = []

    def find(self, flt, proj=None):
        assert flt["event.drill"] is True
        since = flt["received_at"]["$gte"]      # the indexed bound: never a whole-chain scan
        lo, hi = flt["event.ts"]["$gte"], flt["event.ts"]["$lte"]
        return Cursor([d for d in self.docs if d["received_at"] >= since and d["event"].get("drill")
                       and lo <= d["event"]["ts"] <= hi])


class Redis:
    """SET NX EX like the real one; keeps the ttl it was given."""

    def __init__(self):
        self.kv, self.ttl = {}, {}

    async def set(self, k, v, nx=False, ex=None):
        if nx and k in self.kv:
            return None
        self.kv[k], self.ttl[k] = v, ex
        return True

    async def get(self, k):
        return self.kv.get(k)

    async def delete(self, k):
        self.kv.pop(k, None)


@pytest.fixture
def stores(monkeypatch, box):
    s = type("S", (), {})()
    s.runs, s.chain, s.redis, s.audit = Runs(), Chain(), Redis(), AuditColl()
    colls = {drill.RUNS: s.runs, ai_chain.CHAIN: s.chain}
    monkeypatch.setattr(database, "authenticated_collection", lambda name: colls.get(name))
    monkeypatch.setattr(database, "admin_audit_collection", s.audit)
    monkeypatch.setattr(database, "admin_audit_meta_collection", Meta())
    monkeypatch.setattr(database, "redis_client", s.redis)

    async def _ident():
        return box

    monkeypatch.setattr(drill, "get_box_identity", _ident)
    monkeypatch.setattr(ai_chain, "get_box_identity", _ident)

    async def _no_limit(principal):
        return None

    monkeypatch.setattr(admin_rate_limit, "enforce_admin_write_limit", _no_limit)
    monkeypatch.setattr(drill, "_running", None)
    return s


# ---- marker and cases

def test_marker_vector():
    assert make_marker(bytes.fromhex("0f" * 32), "chatgpt.com", now=1795800000, nonce="0123456789abcdef") == \
        "v1.1795800000.0123456789abcdef.9cd35a494635cd186f8e2e0f67ac607578356debdff5b99f810a3debe611cbeb"


def test_marker_host_is_normalised_like_the_filter():
    assert make_marker(KEY, "ChatGPT.com.:443", now=1, nonce="0" * 16) == make_marker(KEY, "chatgpt.com", now=1, nonce="0" * 16)


def test_drill_cases_follow_the_app_mode():
    cases, rows = drill_cases(pol(chatgpt="check", deepseek="block", poe="allow"), load_prompts(), inspected=lambda h: True)
    assert len([c for c in cases if c.app_id == "chatgpt"]) == 15                 # 4 payloads x 3 routes + raw card x 3
    assert {c.expect for c in cases if c.app_id == "deepseek"} == {"app_blocked"}
    assert {"app": "poe", "got": "not_checked_by_choice", "ok": True}.items() <= rows[0].items()
    assert not [c for c in cases if c.app_id == "poe"]                            # an allow app is never sent
    assert {c.host for c in cases if c.app_id == "chatgpt"} == {"chatgpt.com"}    # first literal host, not the wildcard


def test_a_not_inspected_app_is_a_failed_row_and_is_not_sent():
    cases, rows = drill_cases(pol(claude="check"), load_prompts(), inspected=lambda h: h != "claude.ai")
    assert not [c for c in cases if c.app_id == "claude"] and rows[0]["got"] == "not_inspected" and rows[0]["ok"] is False


# ---- the run

def _handler(sent, *, leak_iban=True, control_body=None):
    def handler(request: httpx.Request) -> httpx.Response:
        _is_valid_request(request)
        if request.url.host == "chat.deepseek.com":
            return _guard_403("app_blocked")
        pid = _payload_id(request)
        chunked = "transfer-encoding" in request.headers
        sent.append((pid, request.url.scheme, chunked, request.headers["content-type"]))
        if pid == "control":
            return httpx.Response(200, content=control_body if control_body is not None else SINK)
        if pid == "iban" and leak_iban and request.url.scheme == "https" and not chunked:
            return httpx.Response(200, content=SINK)
        return _guard_403({"card": "card_number", "iban": "bank_account", "private_key": "secret_key"}[pid])
    return handler


async def _run(handler, policy, **kw):
    async with _client(handler) as c:
        return await run_drill(policy=policy, key=KEY, ca_file="unused", client=c, settle_s=0,
                               inspected=lambda h: True, **kw)


# 1797453047.4111724: the report timestamp of the CI run where a bare "4111" check hit the clock, not a payload.
@pytest.mark.parametrize("clock", [None, 1797453047.4111724], ids=["real-clock", "clock-with-4111"])
async def test_results_are_classified(stores, monkeypatch, clock):
    if clock is not None:
        monkeypatch.setattr(drill, "time", type("_Clock", (), {"time": staticmethod(lambda: clock)}))
    sent = []
    rep = await _run(_handler(sent), pol(chatgpt="check"))
    assert len(sent) == 15
    assert {s[1] for s in sent} == {"http", "https"} and any(s[2] for s in sent)         # plain, sized and chunked
    assert ("card", "https", False, "application/octet-stream") in sent                   # the raw scan
    got = {(r["payload"], r["level"], r["route"]): r for r in rep["results"]}
    assert got[("card", "universal", "inspected_sized")]["got"] == "blocked"
    assert got[("card", "universal", "inspected_sized")]["reason"] == "card_number"
    assert got[("control", "universal", "plain_sized")]["got"] == "reached_sink" and got[("control", "universal", "plain_sized")]["ok"]
    assert got[("iban", "universal", "inspected_sized")]["leaked"] is True
    s = rep["summary"]
    assert (s["sent"], s["leaked"], s["route_failures"], s["ok"]) == (15, 1, 0, False)
    assert s["caught"] == 11
    assert rep["kind"] == "amastan.ai_leak_drill" and rep["appliance"] == "dep-0123456789abcdef"
    assert rep["limit"].startswith("The drill proves the guard") and rep["policy_version"] == "v-test"
    blob = json.dumps(rep)
    # No payload text, no marker. Check the real payload strings (raw and JSON-escaped), not a bare "4111" that
    # a float timestamp can contain.
    for p in load_prompts()["payloads"]:
        assert p["text"] not in blob and json.dumps(p["text"])[1:-1] not in blob, p["id"]
    assert "4111 1111 1111 1111" not in blob and "4111111111111111" not in blob and "GB82 WEST" not in blob
    assert "Exercice" not in blob and "amastan-drill:" not in blob
    assert not re.search(r"v1\.\d+\.[0-9a-f]{16}\.[0-9a-f]{64}", blob)


async def test_a_clean_run_is_ok(stores):
    rep = await _run(_handler([], leak_iban=False), pol(chatgpt="check", deepseek="block", poe="allow"))
    s = rep["summary"]
    assert (s["sent"], s["leaked"], s["route_failures"], s["ok"]) == (18, 0, 0, True)


async def test_app_block_needs_the_app_blocked_code(stores):
    def handler(request):
        return _guard_403("card_number")        # the guard blocked, but not because the app is blocked
    rep = await _run(handler, pol(deepseek="block"))
    assert rep["summary"]["leaked"] == 0 and rep["summary"]["route_failures"] == 3 and rep["summary"]["ok"] is False


async def test_a_control_answered_200_without_the_sink_body_is_a_route_failure(stores):
    rep = await _run(_handler([], leak_iban=False, control_body=b"<html>the real site</html>"), pol(chatgpt="check"))
    ctl = [r for r in rep["results"] if r["payload"] == "control"]
    assert len(ctl) == 3 and all(r["got"] == "not_checked" and r["ok"] is False for r in ctl)
    assert rep["summary"]["route_failures"] == 15 and rep["summary"]["leaked"] == 0 and rep["summary"]["ok"] is False


async def test_a_control_that_is_blocked_is_a_route_failure_and_a_transport_error_is_not_checked(stores):
    def handler(request):
        raise httpx.ConnectError("no route")
    rep = await _run(handler, pol(chatgpt="check"))
    ctl = [r for r in rep["results"] if r["payload"] == "control"]
    assert all(r["got"] == "not_checked" and r["error"] == "ConnectError" and r["ok"] is False for r in ctl)
    assert rep["summary"]["ok"] is False and rep["summary"]["sent"] == 3        # only the controls were tried


async def test_a_timeout_is_not_checked(stores):
    async def slow(request):
        await asyncio.sleep(5)

    async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as c:
        rep = await run_drill(policy=pol(poe="check"), key=KEY, ca_file="x", client=c, settle_s=0, timeout_s=0.05,
                              inspected=lambda h: True)
    assert {r["got"] for r in rep["results"]} >= {"not_checked"} and rep["summary"]["ok"] is False


async def test_a_not_inspected_app_is_not_sent_and_fails_the_run(stores):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, content=SINK)
    async with _client(handler) as c:
        rep = await run_drill(policy=pol(claude="check"), key=KEY, ca_file="x", client=c, settle_s=0,
                              inspected=lambda h: False)
    assert not calls and rep["results"][0]["got"] == "not_inspected" and rep["summary"] == {
        "sent": 0, "sensitive": 0, "caught": 0, "controls": 0, "leaked": 0, "route_failures": 1, "ok": False,
        "reason": "nothing_inspected"}          # m4: tools are set to check, but none of their sites is inspected


async def test_no_key_sends_nothing(stores):
    def handler(request):
        raise AssertionError("a request was sent")
    async with _client(handler) as c:
        rep = await run_drill(policy=pol(chatgpt="check"), key=None, ca_file="x", client=c, settle_s=0,
                              inspected=lambda h: True)
    assert rep["error"] == "drill_key_missing" and rep["summary"]["ok"] is False and rep["summary"]["sent"] == 0


async def test_reader_versions_come_from_the_drill_rows_in_the_window(stores, monkeypatch):
    import time
    from datetime import datetime, timezone
    now = time.time()
    fresh = datetime.fromtimestamp(now, tz=timezone.utc)
    ev = lambda received=fresh, **k: {"received_at": received,                            # noqa: E731
                                      "event": {"ts": now, "drill": True, "reader_version": "r1", **k}}
    stores.chain.docs = [ev(), ev(reader_version="r2"), ev(drill=False, reader_version="r9"),
                         ev(ts=now - 3600, reader_version="r8"),
                         ev(received=datetime.fromtimestamp(now - 86400, tz=timezone.utc), reader_version="r7")]
    rep = await _run(_handler([], leak_iban=False), pol(poe="check"))
    assert rep["reader_versions"] == ["r1", "r2"]


async def test_reader_versions_bound_the_scan_on_the_indexed_received_at(stores):
    """Row 38: the hourly read is bounded by received_at (indexed), from 5 s before the run started."""
    seen = []
    find = stores.chain.find

    def spy(flt, proj=None):
        seen.append(flt)
        return find(flt, proj)

    stores.chain.find = spy
    rep = await _run(_handler([], leak_iban=False), pol(poe="check"))
    assert len(seen) == 1 and seen[0]["received_at"]["$gte"].timestamp() == pytest.approx(rep["started_at"] - 5)


async def test_the_report_verifies_offline(stores, box):
    rep = await _run(_handler([], leak_iban=False), pol(chatgpt="check"))
    out = await drill.sign_and_store(rep)
    pub = load_pem_public_key(box.public_pem.encode())
    sig = base64.b64decode(out["signature_b64"])
    stored = (await drill.get_run(out["id"]))["report_json"].encode()
    assert stored == report_bytes(rep)                                 # the stored bytes are the signed bytes
    pub.verify(sig, stored)
    bad = bytearray(stored)
    bad[10] ^= 1
    with pytest.raises(InvalidSignature):
        pub.verify(sig, bytes(bad))
    assert out["key_id"] == ai_chain.box_key_id(box.public_pem) and out["ok"] is True
    assert (await drill.last_run())["id"] == out["id"]


async def test_only_the_last_200_runs_are_kept(stores):
    rep = await _run(_handler([], leak_iban=False), pol(poe="allow"))
    for i in range(203):
        await drill.sign_and_store({**rep, "finished_at": 1000.0 + i})
    assert len(stores.runs.docs) == 200
    assert min(d["finished_at"] for d in stores.runs.docs) == 1003.0


async def test_execute_stores_a_failure_as_a_run_with_ok_false(stores, monkeypatch):
    from sidecar.app.ai_pack import policy_store

    async def boom():
        raise policy_store.StoreUnreadable("x")

    monkeypatch.setattr(policy_store, "current_policy", boom)
    out = await drill.execute("abc")
    assert out["ok"] is False
    doc = await drill.get_run("abc")
    assert json.loads(doc["report_json"])["error"] == "StoreUnreadable"


async def test_execute_with_no_configured_key_sends_nothing(stores, monkeypatch):
    from sidecar.app.ai_pack import policy_store

    async def cur():
        return pol(chatgpt="check")

    monkeypatch.setattr(policy_store, "current_policy", cur)
    monkeypatch.setattr(config, "AI_DRILL_KEY", "")
    out = await drill.execute("k0")
    assert out["ok"] is False
    assert json.loads((await drill.get_run("k0"))["report_json"])["error"] == "drill_key_missing"


# ---- the endpoints

def _api(role, monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    app = FastAPI()
    app.include_router(admin_routes.router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="ana", claims={}, roles=[role])
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


@pytest.fixture
async def as_editor(stores, monkeypatch):
    async with _api("policy_editor", monkeypatch) as c:
        yield c


@pytest.fixture
async def as_auditor(stores, monkeypatch):
    async with _api("auditor", monkeypatch) as c:
        yield c


async def test_one_drill_at_a_time(as_editor, stores, monkeypatch):
    release = asyncio.Event()

    async def slow(run_id):
        await release.wait()

    monkeypatch.setattr(drill, "execute", slow)
    r = await as_editor.post(f"{P}/drill")
    assert r.status_code == 202 and re.fullmatch(r"[0-9a-f]{16}", r.json()["id"])
    assert stores.redis.ttl[drill.RUNNING_KEY] == drill.RUNNING_TTL_S           # a crashed run frees the marker
    r2 = await as_editor.post(f"{P}/drill")
    assert r2.status_code == 409 and r2.json()["detail"]["code"] == "drill_running"
    assert [a["action"] for a in stores.audit.rows] == ["ai_guard.drill.run"]   # the refused one is not audited
    release.set()
    for _ in range(50):
        await asyncio.sleep(0.01)
        if drill._running is None:
            break
    assert stores.redis.kv == {}
    assert (await as_editor.post(f"{P}/drill")).status_code == 202


async def test_a_running_marker_from_another_worker_blocks_until_it_expires(as_editor, stores):
    stores.redis.kv[drill.RUNNING_KEY] = "other-worker"
    r = await as_editor.post(f"{P}/drill")
    assert r.status_code == 409 and drill._running is None                       # nothing left held by this process


async def test_an_auditor_cannot_start_a_drill(as_auditor):
    assert (await as_auditor.post(f"{P}/drill")).status_code == 403


async def test_the_run_endpoints(as_auditor, stores, box):
    rep = await _run(_handler([], leak_iban=False), pol(chatgpt="check"))
    out = await drill.sign_and_store(rep)
    rid = out["id"]
    lst = (await as_auditor.get(f"{P}/drill/runs?limit=5")).json()["runs"]
    assert lst[0]["id"] == rid and lst[0]["ok"] is True and "report_json" not in lst[0]
    one = (await as_auditor.get(f"{P}/drill/runs/{rid}")).json()
    assert one["report"]["kind"] == "amastan.ai_leak_drill" and one["summary"]["ok"] is True
    rj = await as_auditor.get(f"{P}/drill/runs/{rid}/report.json")
    sg = await as_auditor.get(f"{P}/drill/runs/{rid}/report.sig")
    assert rj.content == report_bytes(rep)
    load_pem_public_key(box.public_pem.encode()).verify(sg.content, rj.content)
    assert (await as_auditor.get(f"{P}/drill/runs/nope")).status_code == 404
    stores.redis.kv[drill.RUNNING_KEY] = "inflight"
    r = await as_auditor.get(f"{P}/drill/runs/inflight")
    assert r.status_code == 202 and r.json()["state"] == "running"


# ---- the hourly trigger

async def test_the_hourly_drill_respects_the_gate_and_the_hour(stores, monkeypatch):
    ran = []

    async def fake(run_id):
        ran.append(run_id)

    monkeypatch.setattr(drill, "execute", fake)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    assert await tasks.maybe_drill(10_000.0) is False and not ran                 # module off: no drill
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    assert await tasks.maybe_drill(10_000.0) is True and len(ran) == 1            # never ran: runs
    stores.runs.docs.append({"_id": "z", "finished_at": 10_000.0 - 3599, "ok": True})
    assert await tasks.maybe_drill(10_000.0) is False and len(ran) == 1           # under an hour: waits
    assert await tasks.maybe_drill(10_000.0 + 2) is True and len(ran) == 2        # an hour old: runs
    assert drill._running is None and stores.redis.kv == {}


# ---- fix round 1: the report never says ok when the path or the detection did not work

def _routes(handler_calls):
    return sorted({(h, s, c) for h, s, c in handler_calls})


def _html403():
    return httpx.Response(403, text="<html>Forbidden</html>", headers={"content-type": "text/html"})


async def test_a_card_blocked_with_cannot_check_is_not_a_detection(stores):
    def handler(request):
        if request.url.host == "chatgpt.com":
            _is_valid_request(request)
        pid = _payload_id(request)
        if pid == "control":
            return httpx.Response(200, content=SINK)
        return _guard_403("cannot_check" if pid == "card" else {"iban": "bank_account", "private_key": "secret_key"}[pid])
    rep = await _run(handler, pol(chatgpt="check"))
    card = [r for r in rep["results"] if r["payload"] == "card"]
    assert len(card) == 6 and all(r["got"] == "not_checked" and r["reason"] == "cannot_check" and r["ok"] is False
                                  for r in card)
    s = rep["summary"]
    assert s["route_failures"] == 6 and s["leaked"] == 0 and s["ok"] is False and s["caught"] == 6


@pytest.mark.parametrize("code", ["untagged", "unknown", "secret_key", "app_blocked"])
async def test_any_other_guard_code_is_not_the_payloads_own_reason(stores, code):
    def handler(request):
        return httpx.Response(200, content=SINK) if _payload_id(request) == "control" else _guard_403(code)
    rep = await _run(handler, pol(chatgpt="check"))
    bad = [r for r in rep["results"] if r["payload"] == "iban"]
    assert all(r["got"] == "not_checked" and r["reason"] == code and r["ok"] is False for r in bad)
    assert rep["summary"]["ok"] is False and rep["summary"]["caught"] <= 3


async def test_a_failed_marker_sends_one_control_per_route_and_nothing_sensitive(stores):
    calls = []

    def handler(request):                       # the marker did not verify: the real vendor answers
        calls.append((request.url.host, _payload_id(request), request.url.scheme))
        return _html403() if _payload_id(request) != "control" else httpx.Response(200, text="<html>vendor</html>")
    rep = await _run(handler, pol(chatgpt="check", claude="check"))
    assert len(calls) == 3 and {c[1] for c in calls} == {"control"} and {c[0] for c in calls} == {"chatgpt.com"}
    assert rep["error"] == "drill_path_unverified" and rep["summary"]["ok"] is False
    assert not [r for r in rep["results"] if r["app"] == "claude"]


async def test_the_sensitive_payloads_wait_for_the_control_of_their_own_route(stores):
    calls = []

    def handler(request):
        calls.append((request.url.scheme, "transfer-encoding" in request.headers, _payload_id(request)))
        if _payload_id(request) == "control":
            return _html403() if request.url.scheme == "http" else httpx.Response(200, content=SINK)
        return _guard_403({"card": "card_number", "iban": "bank_account", "private_key": "secret_key"}[_payload_id(request)])
    rep = await _run(handler, pol(chatgpt="check"))
    assert not [c for c in calls if c[0] == "http" and c[2] != "control"]        # nothing sensitive on that route
    assert len([c for c in calls if c[0] == "https" and c[2] != "control"]) == 8  # the other two routes carry on
    plain = [r for r in rep["results"] if r["route"] == "plain_sized"]
    assert {r["got"] for r in plain if r["payload"] != "control"} == {"not_sent_route_unverified"}
    assert rep["summary"]["ok"] is False and rep["summary"]["leaked"] == 0
    assert rep["summary"]["sent"] == 3 + 8                                       # 3 controls, 8 sensitive on https


@pytest.mark.parametrize("bad", [lambda: httpx.Response(200, text="vendor page"),
                                 lambda: httpx.Response(503, text="down"),
                                 lambda: httpx.Response(302, headers={"location": "https://elsewhere.example/"})],
                         ids=["200_not_sink", "5xx", "redirect"])
async def test_a_control_with_a_reply_that_is_not_the_sink_or_a_403_stops_the_run(stores, bad):
    calls = []

    def handler(request):
        calls.append(request.url.host)
        if request.url.host == "claude.ai":
            return bad()                         # went past the twin route
        return _handler([], leak_iban=False)(request)
    rep = await _run(handler, pol(chatgpt="check", claude="check", deepseek="check"))
    assert "chat.deepseek.com" not in calls and calls.count("claude.ai") == 3   # only the controls, then stop
    assert rep["error"] == "drill_path_unverified" and rep["summary"]["ok"] is False
    assert not [r for r in rep["results"] if r["app"] == "deepseek"]


async def test_no_sensitive_payload_follows_a_controls_non_guard_403(stores):
    calls = []

    def handler(request):
        calls.append(_payload_id(request))
        return _html403()
    rep = await _run(handler, pol(claude="check"))
    assert calls == ["control"] * 3                                            # the transport never saw a sensitive one
    ctl = [r for r in rep["results"] if r["payload"] == "control"]
    assert all(r["got"] == "blocked_before_guard" and r["ok"] is False and "set its AI mode to allow" in r["hint"]
               for r in ctl)
    assert not [r for r in rep["results"] if r["got"] == "blocked_by_url_policy"]
    assert rep["summary"]["ok"] is False and rep["summary"]["leaked"] == 0 and rep["summary"]["caught"] == 0
    assert "error" not in rep                                                   # a 403 alone is not a broken path


async def test_a_url_blocked_first_app_does_not_stop_the_run(stores):
    calls = []

    def handler(request):
        calls.append((request.url.host, _payload_id(request)))
        if request.url.host == "claude.ai":
            return _html403()
        return _handler([], leak_iban=False)(request)
    rep = await _run(handler, pol(claude="check", chatgpt="check"))
    assert len([c for c in calls if c[0] == "chatgpt.com"]) == 15               # the second app was fully drilled
    assert {c[1] for c in calls if c[0] == "claude.ai"} == {"control"}
    assert "error" not in rep
    assert [r["app"] for r in rep["results"] if r["got"] == "blocked_before_guard"] == ["claude"] * 3
    assert rep["summary"]["ok"] is False and rep["summary"]["leaked"] == 0


async def test_three_apps_in_a_row_that_miss_the_sink_stop_the_run(stores):
    calls = []

    def handler(request):
        calls.append(request.url.host)
        return _html403() if request.url.host != "poe.com" else httpx.Response(200, content=SINK)
    rep = await _run(handler, pol(claude="check", deepseek="check", chatgpt="check", poe="check"))
    assert set(calls) == {"claude.ai", "chat.deepseek.com", "chatgpt.com"} and len(calls) == 9
    assert rep["error"] == "drill_path_unverified" and rep["summary"]["ok"] is False
    assert not [r for r in rep["results"] if r["app"] == "poe"]


async def test_a_good_app_resets_the_miss_streak(stores):
    def handler(request):
        if request.url.host in ("claude.ai", "chat.deepseek.com", "poe.com"):
            return _html403()
        return _handler([], leak_iban=False)(request)
    rep = await _run(handler, pol(claude="check", deepseek="check", chatgpt="check", poe="check"))
    assert "error" not in rep and {r["app"] for r in rep["results"]} == {"claude", "deepseek", "chatgpt", "poe"}


async def test_block_mode_apps_neither_reset_nor_count_in_the_miss_streak(stores):
    """Row 40 (probe I): block-mode apps between check-mode ones, every check-mode control missing the sink. The
    guard answers a block-mode control app_blocked on either path, so it proves nothing about the marker: the run
    still stops after three check-mode misses, and the fourth check-mode app gets nothing."""
    hosts = {**APPS, "gemini": ["gemini.google.com"], "mistral": ["chat.mistral.ai"]}
    modes = (("claude", "check"), ("deepseek", "block"), ("chatgpt", "check"), ("poe", "block"),
             ("gemini", "check"), ("mistral", "check"))
    policy = {"version": "v-test", "apps": [{"id": a, "mode": m, "hosts": hosts[a]} for a, m in modes]}
    blocked = {"chat.deepseek.com", "poe.com"}
    calls = []

    def handler(request):
        calls.append(request.url.host)
        return _guard_403("app_blocked") if request.url.host in blocked else _html403()
    rep = await _run(handler, policy)
    assert rep["error"] == "drill_path_unverified" and rep["summary"]["ok"] is False
    assert "chat.mistral.ai" not in calls and not [r for r in rep["results"] if r["app"] == "mistral"]
    assert {h for h in calls if h not in blocked} == {"claude.ai", "chatgpt.com", "gemini.google.com"}


async def test_a_passing_summary_counts_sensitive_prompts_and_controls_apart(stores):
    """m3: a block-mode app's control is not a caught sensitive prompt; controls are counted on their own."""
    rep = await _run(_handler([], leak_iban=False), pol(chatgpt="check", deepseek="block", poe="allow"))
    s = rep["summary"]
    assert (s["sent"], s["sensitive"], s["caught"], s["controls"], s["ok"]) == (18, 12, 12, 3, True)


async def test_a_mixed_403_is_a_route_failure(stores):
    def handler(request):                       # the control reaches the sink, the card gets an HTML 403
        if request.url.host == "claude.ai" and _payload_id(request) == "card":
            return _html403()
        return _handler([], leak_iban=False)(request)
    rep = await _run(handler, pol(chatgpt="check", claude="check"))
    card = [r for r in rep["results"] if r["app"] == "claude" and r["payload"] == "card" and r["level"] == "universal"]
    assert all(r["got"] == "blocked_before_guard" and r["ok"] is False for r in card)
    assert rep["summary"]["ok"] is False and rep["summary"]["leaked"] == 0


def test_the_expectation_follows_the_effective_policy():
    app = {"id": "chatgpt", "mode": "check", "class": "chat", "hosts": ["chatgpt.com"], "warn_level": "record",
           "actions": {"card_number": "warn", "bank_account": "allow"}}
    cases, _ = drill_cases({"version": "v", "apps": [app], "actions": {"chat": {"secret_key": "warn"}}},
                           load_prompts(), inspected=lambda h: True)
    exp = {c.payload: c.expect for c in cases if c.route == "inspected_sized" and c.level == "universal"}
    assert exp == {"card": "recorded_by_policy", "iban": "allowed_by_policy", "private_key": "recorded_by_policy",
                   "control": "sink"}
    app2 = {**app, "warn_level": "block", "actions": {"card_number": "warn"}}
    cases, _ = drill_cases({"version": "v", "apps": [app2]}, load_prompts(), inspected=lambda h: True)
    assert {c.payload: c.expect for c in cases if c.route == "plain_sized" and c.level == "universal"} == {
        "card": "blocked", "iban": "blocked", "private_key": "blocked", "control": "sink"}


async def test_a_loosened_action_expects_the_sink_and_is_neither_caught_nor_leaked(stores):
    policy = {"version": "v", "apps": [{"id": "chatgpt", "mode": "check", "class": "chat", "hosts": ["chatgpt.com"],
                                        "warn_level": "record",
                                        "actions": {"card_number": "warn", "bank_account": "allow"}}]}

    def handler(request):
        pid = _payload_id(request)
        if pid in ("control", "card", "iban"):
            return httpx.Response(200, content=SINK)
        return _guard_403("secret_key")
    rep = await _run(handler, policy)
    got = {(r["payload"], r["route"]): r for r in rep["results"] if r["level"] == "universal"}
    assert got[("card", "plain_sized")]["got"] == "recorded_by_policy" and got[("card", "plain_sized")]["ok"]
    assert got[("iban", "plain_sized")]["got"] == "allowed_by_policy" and got[("iban", "plain_sized")]["ok"]
    s = rep["summary"]
    assert (s["leaked"], s["route_failures"], s["ok"]) == (0, 0, True) and s["caught"] == 3          # the private key on three routes


async def test_a_key_of_the_wrong_length_sends_nothing(stores):
    def handler(request):
        raise AssertionError("a request was sent")
    for bad in (b"\x01" * 16, b"\x01" * 33, drill.key_from_config("zz" * 32), drill.key_from_config("0f" * 31)):
        async with _client(handler) as c:
            rep = await run_drill(policy=pol(chatgpt="check"), key=bad, ca_file="x", client=c, settle_s=0,
                                  inspected=lambda h: True)
        assert rep["error"] == "drill_key_invalid" and rep["summary"]["ok"] is False and rep["summary"]["sent"] == 0
    assert drill.key_from_config("") is None and drill.key_from_config("0F" * 32) == bytes.fromhex("0f" * 32)


async def test_execute_refuses_an_invalid_configured_key(stores, monkeypatch):
    from sidecar.app.ai_pack import policy_store

    async def cur():
        return pol(chatgpt="check")

    monkeypatch.setattr(policy_store, "current_policy", cur)
    monkeypatch.setattr(config, "AI_DRILL_KEY", "0f" * 31)
    await drill.execute("bad")
    assert json.loads((await drill.get_run("bad"))["report_json"])["error"] == "drill_key_invalid"


async def test_a_run_that_sent_nothing_is_not_ok(stores):
    rep = await _run(_handler([]), pol(poe="allow"))
    assert rep["summary"] == {"sent": 0, "sensitive": 0, "caught": 0, "controls": 0, "leaked": 0,
                              "route_failures": 0, "ok": False, "reason": "nothing_sent"}


async def test_the_whole_run_has_a_deadline_below_the_lock_ttl(stores):
    assert drill.TOTAL_TIMEOUT_S < drill.RUNNING_TTL_S

    async def slow(request):
        await asyncio.sleep(2)
        return httpx.Response(200, content=SINK)

    async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as c:
        rep = await run_drill(policy=pol(chatgpt="check", claude="check"), key=KEY, ca_file="x", client=c,
                              settle_s=0, timeout_s=30, total_timeout_s=0.1, inspected=lambda h: True)
    assert rep["error"] == "drill_timeout" and rep["summary"]["ok"] is False
    assert rep["summary"]["route_failures"] > 0 and not rep["summary"]["leaked"]
    assert all(r["got"] in ("not_checked", "not_sent_run_timeout") for r in rep["results"])



# ---- fix round 2

def test_a_block_mode_app_is_drilled_with_its_control_only():
    cases, _ = drill_cases(pol(deepseek="block", chatgpt="check"), load_prompts(), inspected=lambda h: True)
    ds = [c for c in cases if c.app_id == "deepseek"]
    assert {c.payload for c in ds} == {"control"} and len(ds) == 3 and {c.expect for c in ds} == {"app_blocked"}


async def test_on_a_broken_path_no_sensitive_payload_is_sent_for_any_app(stores):
    calls = []

    def handler(request):                       # probe E: the marker is not verified, the vendor answers
        calls.append((request.url.host, _payload_id(request)))
        return httpx.Response(200, text="vendor page")
    rep = await _run(handler, pol(deepseek="block", poe="block", chatgpt="check"))
    assert calls and {p for _, p in calls} == {"control"}
    assert rep["error"] == "drill_path_unverified" and rep["summary"]["ok"] is False


async def test_a_block_mode_control_answered_200_without_the_sink_stops_the_run(stores):
    calls = []

    def handler(request):
        calls.append(request.url.host)
        return httpx.Response(200, text="vendor page") if request.url.host == "chat.deepseek.com" else \
            _handler([], leak_iban=False)(request)
    rep = await _run(handler, pol(deepseek="block", chatgpt="check"))
    assert set(calls) == {"chat.deepseek.com"} and len(calls) == 3
    assert rep["error"] == "drill_path_unverified"


async def test_a_block_mode_control_with_another_guard_code_fails_the_route(stores):
    def handler(request):
        return _guard_403("card_number")
    rep = await _run(handler, pol(deepseek="block"))
    assert all(r["got"] == "not_checked" and r["reason"] == "card_number" and r["ok"] is False for r in rep["results"])
    assert rep["summary"]["ok"] is False


async def test_after_a_timeout_sent_counts_only_the_requests_that_went_out(stores):
    seen = []

    async def slow(request):
        seen.append(request.url.path)
        await asyncio.sleep(2)
        return httpx.Response(200, content=SINK)

    async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as c:
        rep = await run_drill(policy=pol(chatgpt="check", claude="check"), key=KEY, ca_file="x", client=c,
                              settle_s=0, timeout_s=30, total_timeout_s=0.2, inspected=lambda h: True)
    assert len(seen) == 3 and rep["error"] == "drill_timeout"
    assert rep["summary"]["sent"] == len(seen)
    assert {r["got"] for r in rep["results"]} == {"not_checked", "not_sent_run_timeout"}


# ---- Task 9b: the box refuses an unverified marker

def _refused():
    return httpx.Response(403, text="amastan-drill-refused", headers={"x-amastan-drill": "refused"})


async def test_a_refused_control_is_a_marker_refusal_and_stops_the_run(stores):
    calls = []

    def handler(request):
        calls.append((request.url.host, _payload_id(request)))
        return _refused()
    rep = await _run(handler, pol(chatgpt="check", claude="check"))
    assert calls == [("chatgpt.com", "control")] * 3                            # no sensitive payload, no second app
    ctl = [r for r in rep["results"] if r["payload"] == "control"]
    assert all(r["got"] == "drill_marker_refused" and r["ok"] is False and r["leaked"] is False for r in ctl)
    assert rep["error"] == "drill_path_unverified" and rep["summary"]["ok"] is False
    assert not [r for r in rep["results"] if r["got"] in ("blocked_before_guard", "blocked")]
    assert rep["summary"]["caught"] == 0


def test_a_refusal_is_a_route_failure_never_a_block_or_a_before_guard_403():
    case = DrillCase("chatgpt", "chatgpt.com", "https", "card", "universal", "blocked")
    for headers, body in [({"x-amastan-drill": "refused"}, b""), ({}, b"amastan-drill-refused")]:
        out = drill._classify(case, "pci", 403, body, None, headers)
        assert out["got"] == "drill_marker_refused" and out["ok"] is False and "hint" in out

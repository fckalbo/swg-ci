"""A real grpc.aio server on a unix socket, driven with the client stub."""
import asyncio
import json
import os
import socket
import stat
import time

import grpc
import pytest
from _support import CARD_BODY, POL, ShortDir
from envoy.config.core.v3 import base_pb2
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pbg
from grpc_health.v1.health_pb2 import HealthCheckRequest, HealthCheckResponse
from grpc_health.v1.health_pb2_grpc import HealthStub

from ai_guard import server as server_mod
from ai_guard.limits import Limits
from ai_guard.pipeline import needs_check
from ai_guard.server import GuardServer, meta_from_headers, timed_check


class StaticPolicy:
    def __init__(self, policy):
        self.policy = policy

    def current(self):
        return self.policy


class FakeSink:
    def __init__(self):
        self.added = []

    def add(self, meta, outcome, identity=None):
        self.added.append((meta, outcome, identity))


class FakeRedis:
    def __init__(self, data=None, delay=0.0):
        self.data, self.delay, self.keys = data or {}, delay, []

    async def get(self, key):
        self.keys.append(key)
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.data.get(key)


AGENT = json.dumps({"device_id": "dev-1", "hostname": "PC-FIN-07", "os_user": "k.amrani", "ts": 1}).encode()


@pytest.fixture
async def guard(tmp_path):
    d = ShortDir(tmp_path)
    sock = d.path / "guard-0.sock"
    sink, redis = FakeSink(), FakeRedis({"tenant:global:swg:source_by_ip:10.0.0.7": AGENT})
    srv = GuardServer(str(sock), policy_store=StaticPolicy(POL), sink=sink, limits=Limits(), redis=redis)
    await srv.start()
    ch = grpc.aio.insecure_channel(f"unix:{sock}")
    g = type("G", (), {})()
    g.srv, g.sink, g.redis, g.sock, g.ch = srv, sink, redis, sock, ch
    g.stub, g.health = pbg.ExternalProcessorStub(ch), HealthStub(ch)
    yield g
    await ch.close()
    await srv.stop(None)
    d.cleanup()


@pytest.fixture
def stub(guard):
    return guard.stub


@pytest.fixture
def health_stub(guard):
    return guard.health


def _hdrs(app="chatgpt", ip="10.0.0.7", method="POST", path="/backend-api/conversation", authority="chatgpt.com",
          ct="application/json", extra=()):
    pairs = [(":method", method), (":path", path), (":authority", authority), (":scheme", "https")]
    if ct:
        pairs.append(("content-type", ct))
    if app is not None:
        pairs.append(("x-amastan-ai-app", app))
    if ip is not None:
        pairs.append(("x-amastan-client-ip", ip))
    pairs += list(extra)
    return base_pb2.HeaderMap(headers=[base_pb2.HeaderValue(key=k, raw_value=v.encode()) for k, v in pairs])


async def _exchange(stub, headers, body=None, end_of_stream=True):
    call = stub.Process()
    replies = []
    await call.write(pb.ProcessingRequest(request_headers=pb.HttpHeaders(headers=headers, end_of_stream=body is None)))
    replies.append(await call.read())
    if body is not None and replies[-1].WhichOneof("response") != "immediate_response":
        await call.write(pb.ProcessingRequest(request_body=pb.HttpBody(body=body, end_of_stream=end_of_stream)))
        replies.append(await call.read())
    await call.done_writing()
    assert await call.read() == grpc.aio.EOF
    return replies


def _hdr_pairs(mutation):
    return [(o.header.key, o.header.raw_value.decode()) for o in mutation.set_headers]


# ---- the brief's tests

async def test_block_becomes_a_403(stub):
    replies = await _exchange(stub, headers=_hdrs(app="chatgpt", ip="10.0.0.7"), body=CARD_BODY, end_of_stream=True)
    imm = replies[-1].immediate_response
    assert imm.status.code == 403 and json.loads(imm.body)["error"]["code"] == "card_number"
    assert ("content-type", "application/json; charset=utf-8") in _hdr_pairs(imm.headers)


async def test_clean_body_continues(stub):
    replies = await _exchange(stub, headers=_hdrs(app="chatgpt", ip="10.0.0.7"), body=b'{"p":"hi"}', end_of_stream=True)
    assert replies[-1].WhichOneof("response") == "request_body"


async def test_missing_tag_is_refused(stub):
    replies = await _exchange(stub, headers=_hdrs(app=None, ip="10.0.0.7"), body=b"{}", end_of_stream=True)
    assert replies[-1].immediate_response.status.code == 403


async def test_health_service_answers_serving(health_stub):
    assert (await health_stub.Check(HealthCheckRequest())).status == HealthCheckResponse.SERVING


# ---- mapping details

async def test_block_response_details(stub):
    replies = await _exchange(stub, _hdrs(extra=[("accept-language", "fr-FR,fr;q=0.9")]), CARD_BODY)
    imm = replies[-1].immediate_response
    assert ("cache-control", "no-store") in _hdr_pairs(imm.headers)
    assert all(o.header.value == "" for o in imm.headers.set_headers)          # raw_value only (R22)
    assert imm.details == "amastan_ai_guard_card_number"
    assert json.loads(imm.body)["error"]["message"].startswith("Amastan a arrêté ce message")
    assert replies[0].WhichOneof("response") == "request_headers"               # headers first: empty HeadersResponse


async def test_bodiless_request_is_answered_on_headers(stub):
    replies = await _exchange(stub, _hdrs(method="GET", path="/search?q=carte+4111+1111+1111+1111", ct=None))
    assert len(replies) == 1 and replies[0].immediate_response.status.code == 403
    replies = await _exchange(stub, _hdrs(method="GET", path="/c/abc", ct=None))
    assert len(replies) == 1 and replies[0].WhichOneof("response") == "request_headers"


async def test_partial_text_body_is_cannot_check(stub):
    replies = await _exchange(stub, _hdrs(), b'{"p":"' + b"a" * 5000, end_of_stream=False)
    assert json.loads(replies[-1].immediate_response.body)["error"]["code"] == "cannot_check"


async def test_record_continues_and_writes_an_event(guard):
    replies = await _exchange(guard.stub, _hdrs(), b'{"p":"Document confidentiel"}')
    assert replies[-1].WhichOneof("response") == "request_body"
    await guard.srv.processor.drain()
    assert [o.decision.action for _, o, _ in guard.sink.added] == ["record"]


async def test_event_gets_the_agent_identity(guard):
    await _exchange(guard.stub, _hdrs(), CARD_BODY)
    await guard.srv.processor.drain()
    (m, o, ident), = guard.sink.added
    assert o.decision.reason == "card_number" and m.client_ip == "10.0.0.7" and m.authority == "chatgpt.com"
    assert ident == {"source": "agent", "hostname": "PC-FIN-07", "os_user": "k.amrani", "device_id": "dev-1", "shared": False}
    assert guard.redis.keys == ["tenant:global:swg:source_by_ip:10.0.0.7"]


async def test_allowed_requests_never_look_up_identity(guard):
    await _exchange(guard.stub, _hdrs(), b'{"p":"hi"}')
    await guard.srv.processor.drain()
    assert guard.redis.keys == [] and [o.decision.action for _, o, _ in guard.sink.added] == ["allow"]


async def test_a_slow_identity_lookup_does_not_hold_the_answer(guard):
    guard.redis.delay = 2.0
    t0 = time.monotonic()
    replies = await _exchange(guard.stub, _hdrs(), CARD_BODY)
    assert replies[-1].immediate_response.status.code == 403 and time.monotonic() - t0 < 1.0
    await guard.srv.processor.drain()
    (_, _, ident), = guard.sink.added
    assert ident["source"] == "ip" and time.monotonic() - t0 < 1.5


async def test_header_values_are_read_from_raw_value():
    hm = base_pb2.HeaderMap(headers=[base_pb2.HeaderValue(key="x-amastan-ai-app", raw_value=b"chatgpt"),
                                     base_pb2.HeaderValue(key=":PATH", value="/p?q=1"),
                                     base_pb2.HeaderValue(key="Content-Type", raw_value=b"application/json"),
                                     base_pb2.HeaderValue(key="x-amastan-client-ip", raw_value=b"10.0.0.9")])
    m = meta_from_headers(hm)
    assert (m.app_id, m.path, m.content_type, m.client_ip) == ("chatgpt", "/p?q=1", "application/json", "10.0.0.9")
    assert m.authority == "" and m.content_encoding is None and m.accept_language is None


async def test_empty_tag_is_untagged():
    m = meta_from_headers(_hdrs(app=""))
    assert m.app_id is None


async def test_body_without_headers_is_refused(stub):
    call = stub.Process()
    await call.write(pb.ProcessingRequest(request_body=pb.HttpBody(body=CARD_BODY, end_of_stream=True)))
    reply = await call.read()
    await call.done_writing()
    assert reply.immediate_response.status.code == 403


async def test_a_second_body_message_after_continue_passes(stub):
    call = stub.Process()
    await call.write(pb.ProcessingRequest(request_headers=pb.HttpHeaders(headers=_hdrs(ct="application/octet-stream"),
                                                                         end_of_stream=False)))
    await call.read()
    await call.write(pb.ProcessingRequest(request_body=pb.HttpBody(body=b"\0" * 100, end_of_stream=False)))
    assert (await call.read()).WhichOneof("response") == "request_body"      # partial upload: skipped, continue
    await call.write(pb.ProcessingRequest(request_body=pb.HttpBody(body=CARD_BODY, end_of_stream=True)))
    assert (await call.read()).WhichOneof("response") == "request_body"
    await call.done_writing()


async def test_socket_is_0660_and_a_stale_socket_is_replaced(tmp_path):
    d = ShortDir(tmp_path)
    try:
        path = d.path / "guard-1.sock"
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(path))
        s.close()                                       # a stale socket file left by a dead worker
        srv = GuardServer(str(path), policy_store=StaticPolicy(POL), sink=FakeSink(), limits=Limits())
        await srv.start()
        try:
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o660
            async with grpc.aio.insecure_channel(f"unix:{path}") as ch:
                assert (await HealthStub(ch).Check(HealthCheckRequest(), timeout=2)).status == HealthCheckResponse.SERVING
        finally:
            await srv.stop(None)
    finally:
        d.cleanup()


async def test_refuses_to_replace_a_regular_file(tmp_path):
    d = ShortDir(tmp_path)
    try:
        path = d.path / "guard-2.sock"
        path.write_text("not a socket")
        srv = GuardServer(str(path), policy_store=StaticPolicy(POL), sink=FakeSink(), limits=Limits())
        with pytest.raises(FileExistsError):
            await srv.start()
        assert path.read_text() == "not a socket"
    finally:
        d.cleanup()


# ---- time from arrival (review fix round 1): a busy pool must never push an answer past Envoy's 1 s

def _slow_check(monkeypatch, seconds):
    entered = []
    real = server_mod.check_request

    def slow(meta, body, complete, policy, limits):
        if needs_check(meta, policy):           # the body check is slow; rules 1-2 read nothing
            entered.append(limits.time_budget_ms)
            time.sleep(seconds)
        return real(meta, body, complete, policy, limits)
    monkeypatch.setattr(server_mod, "check_request", slow)
    return entered


async def _timed(stub, headers, body):
    t0 = time.monotonic()
    replies = await _exchange(stub, headers, body)
    return replies[-1], time.monotonic() - t0


def _code(reply):
    if reply.WhichOneof("response") != "immediate_response":
        return reply.WhichOneof("response")
    return json.loads(reply.immediate_response.body)["error"]["code"]


async def test_a_saturated_pool_still_answers_in_time(guard, monkeypatch):
    entered = _slow_check(monkeypatch, 0.5)                    # 4 threads, 12 slow card bodies at once
    jobs = [_timed(guard.stub, _hdrs(), CARD_BODY) for _ in range(12)]
    jobs += [_timed(guard.stub, _hdrs(app=None), CARD_BODY), _timed(guard.stub, _hdrs(app="copilot"), CARD_BODY)]
    results = await asyncio.gather(*jobs)
    assert all(dt < 1.0 for _, dt in results), [round(dt, 3) for _, dt in results]
    codes = [_code(r) for r, _ in results[:12]]
    assert codes.count("card_number") == 4 and codes.count("cannot_check") == 8, codes
    assert _code(results[12][0]) == "untagged" and results[12][1] < 0.3       # rules 1-2 never wait for the pool
    assert _code(results[13][0]) == "request_body" and results[13][1] < 0.3
    assert len(entered) == 8                                    # the third wave was still queued at 900 ms: never run
    assert all(b <= 800 for b in entered) and min(entered) <= 350              # the second wave got what was left
    await guard.srv.processor.drain()
    late = [o for _, o, _ in guard.sink.added if o.decision.reason == "cannot_check"]
    done = [o for _, o, _ in guard.sink.added if o.decision.reason == "card_number"]
    assert len(late) == 8 and len(done) == 4                    # every late answer is an event and a counter
    assert all(o.decision.action == "block" and o.checked for o in late)
    assert all(o.latency_ms >= 850 for o in late) and all(o.latency_ms >= 490 for o in done)   # from arrival


async def test_an_overloaded_worker_answers_at_once(tmp_path, monkeypatch):
    d = ShortDir(tmp_path)
    sock = d.path / "guard-3.sock"
    sink = FakeSink()
    srv = GuardServer(str(sock), policy_store=StaticPolicy(POL), sink=sink, limits=Limits(), max_inflight=2)
    await srv.start()
    try:
        _slow_check(monkeypatch, 0.5)
        async with grpc.aio.insecure_channel(f"unix:{sock}") as ch:
            stub = pbg.ExternalProcessorStub(ch)
            results = await asyncio.gather(*[_timed(stub, _hdrs(), CARD_BODY) for _ in range(4)])
        fast = [r for r, dt in results if dt < 0.3]
        assert len(fast) == 2 and all(_code(r) == "cannot_check" for r in fast)
        assert sorted(_code(r) for r, _ in results) == ["cannot_check", "cannot_check", "card_number", "card_number"]
        assert srv.processor.overloaded == 2
    finally:
        await srv.stop(None)
        d.cleanup()


def test_a_job_that_starts_after_its_budget_does_not_run(monkeypatch):
    from _support import meta
    calls = []
    monkeypatch.setattr(server_mod, "check_request", lambda *a: calls.append(a))
    assert timed_check(meta(), CARD_BODY, True, POL, Limits(), time.monotonic() - 1.0) is None and calls == []
    timed_check(meta(), CARD_BODY, True, POL, Limits(), time.monotonic() - 0.3)
    (_, _, _, _, limits), = calls
    assert 400 <= limits.time_budget_ms <= 500                  # 800 ms minus the 300 ms already spent waiting


# ---- no policy, no serving (health follows the store)

async def test_no_policy_means_not_serving_until_the_first_pull(tmp_path, monkeypatch):
    from _support import FakeSidecar
    from ai_guard.policy import PolicyStore
    from ai_guard.sidecar_client import SidecarClient
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(tmp_path / "missing.yaml"))
    side = FakeSidecar()                                  # answers 503 until it has a policy
    d = ShortDir(tmp_path)
    store = PolicyStore(SidecarClient(side.url))
    srv = GuardServer(str(d.path / "guard-0.sock"), policy_store=store, sink=FakeSink(), limits=Limits())
    await srv.start()
    try:
        async with grpc.aio.insecure_channel(f"unix:{d.path / 'guard-0.sock'}") as ch:
            stub = HealthStub(ch)
            await asyncio.to_thread(store.refresh)
            await srv.sync_health()
            assert (await stub.Check(HealthCheckRequest(), timeout=2)).status == HealthCheckResponse.NOT_SERVING
            side.policy = {"version": "abc123def456", "apps": []}
            await asyncio.to_thread(store.refresh)
            await srv.sync_health()
            assert (await stub.Check(HealthCheckRequest(), timeout=2)).status == HealthCheckResponse.SERVING
    finally:
        await srv.stop(None)
        side.close()
        d.cleanup()


# ---- Task 4b: no policy, no answer (Envoy's failure mode decides; e2e check 32)

async def _no_policy_guard(tmp_path, monkeypatch):
    """A guard whose store has no policy at all: the sidecar answers 503 and the catalogue file is missing."""
    from _support import FakeSidecar
    from ai_guard.policy import PolicyStore
    from ai_guard.sidecar_client import SidecarClient
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(tmp_path / "missing.yaml"))
    side = FakeSidecar()
    d = ShortDir(tmp_path)
    store = PolicyStore(SidecarClient(side.url))
    await asyncio.to_thread(store.refresh)
    assert not store.has_policy
    sink = FakeSink()
    srv = GuardServer(str(d.path / "guard-0.sock"), policy_store=store, sink=sink, limits=Limits())
    await srv.start()
    return side, d, store, sink, srv


async def _try_card(stub):
    """One CARD request as Envoy sends it; (status code, details, replies). Never hangs: done_writing lets a server
    that answered finish the call."""
    call = stub.Process(timeout=5)
    replies = []
    try:
        await call.write(pb.ProcessingRequest(request_headers=pb.HttpHeaders(headers=_hdrs(), end_of_stream=False)))
        replies.append(await call.read())
        await call.write(pb.ProcessingRequest(request_body=pb.HttpBody(body=CARD_BODY, end_of_stream=True)))
        replies.append(await call.read())
        await call.done_writing()
    except grpc.aio.AioRpcError:
        pass                                   # the server ended the call: its status says why
    return await call.code(), await call.details(), [r for r in replies if r is not grpc.aio.EOF]


async def test_no_policy_refuses_every_stream_unavailable_before_reading_it(tmp_path, monkeypatch):
    read = []
    monkeypatch.setattr(server_mod, "meta_from_headers", lambda h: read.append("headers"))
    monkeypatch.setattr(server_mod, "check_request", lambda *a, **k: read.append("check"))
    side, d, store, sink, srv = await _no_policy_guard(tmp_path, monkeypatch)
    try:
        async with grpc.aio.insecure_channel(f"unix:{d.path / 'guard-0.sock'}") as ch:
            code, details, replies = await _try_card(pbg.ExternalProcessorStub(ch))
        assert code == grpc.StatusCode.UNAVAILABLE and "no policy" in details
        assert replies == [] and read == [] and sink.added == []      # nothing read, decided or recorded
        assert srv.processor.no_policy == 1
    finally:
        await srv.stop(None)
        side.close()
        d.cleanup()


async def test_the_first_pull_ends_the_refusal_without_a_restart(tmp_path, monkeypatch):
    side, d, store, sink, srv = await _no_policy_guard(tmp_path, monkeypatch)
    try:
        async with grpc.aio.insecure_channel(f"unix:{d.path / 'guard-0.sock'}") as ch:
            stub = pbg.ExternalProcessorStub(ch)
            code, _, replies = await _try_card(stub)
            assert code == grpc.StatusCode.UNAVAILABLE and replies == []
            side.policy = {"version": "abc123def456", "apps": [
                {"id": "chatgpt", "class": "chat", "hosts": ["chatgpt.com"], "mode": "check", "fail_mode": "open"}]}
            await asyncio.to_thread(store.refresh)
            assert store.has_policy
            code, _, replies = await _try_card(stub)                   # same server, same channel
        assert code == grpc.StatusCode.OK
        assert replies[-1].WhichOneof("response") == "immediate_response"
        assert replies[-1].immediate_response.status.code == 403
        assert json.loads(replies[-1].immediate_response.body)["error"]["code"] == "card_number"
        assert [o.decision.action for _, o, _ in sink.added] == ["block"]
        assert srv.processor.no_policy == 1
    finally:
        await srv.stop(None)
        side.close()
        d.cleanup()


async def test_sync_health_follows_a_store_without_has_policy(guard):
    await guard.srv.sync_health()                         # StaticPolicy has no has_policy: always serving
    assert (await guard.health.Check(HealthCheckRequest())).status == HealthCheckResponse.SERVING


async def test_sync_health_does_not_revive_a_stopped_server(tmp_path):
    d = ShortDir(tmp_path)
    srv = GuardServer(str(d.path / "guard-0.sock"), policy_store=StaticPolicy(POL), sink=FakeSink(), limits=Limits())
    await srv.start()
    await srv.stop(None)
    await srv.sync_health()
    assert srv.health._server_status[""] == HealthCheckResponse.NOT_SERVING
    d.cleanup()


# ---- Plan 5 Task 5: preview events get an identity; app mode block and the per-app cannot_check
from ai_guard.model import AppPolicy, KeywordRule, Policy  # noqa: E402


async def _guard_with(tmp_path, policy):
    d = ShortDir(tmp_path)
    sock = d.path / "guard-0.sock"
    sink, redis = FakeSink(), FakeRedis({"tenant:global:swg:source_by_ip:10.0.0.7": AGENT})
    srv = GuardServer(str(sock), policy_store=StaticPolicy(policy), sink=sink, limits=Limits(), redis=redis)
    await srv.start()
    return d, srv, sink, redis, grpc.aio.insecure_channel(f"unix:{sock}")


async def test_a_preview_event_gets_the_agent_identity_and_the_request_passes(tmp_path):
    pol = Policy("v1", "block", 1_048_576, POL.apps, keywords=(KeywordRule("kw_0a1b2c3d", ("projet atlas",), "block", "preview"),))
    d, srv, sink, redis, ch = await _guard_with(tmp_path, pol)
    try:
        replies = await _exchange(pbg.ExternalProcessorStub(ch), _hdrs(), b'{"p":"le projet atlas"}')
        assert replies[-1].WhichOneof("response") == "request_body"
        await srv.processor.drain()
        (_, o, ident), = sink.added
        assert (o.decision.action, o.decision.mode, o.decision.would) == ("allow", "preview", "block")
        assert ident["source"] == "agent" and redis.keys == ["tenant:global:swg:source_by_ip:10.0.0.7"]
    finally:
        await ch.close(); await srv.stop(None); d.cleanup()


async def test_an_app_in_block_mode_gets_a_403_app_blocked(tmp_path):
    pol = Policy("v1", "block", 1_048_576, {"chatgpt": AppPolicy("chatgpt", "chat", "block", "open")})
    d, srv, sink, redis, ch = await _guard_with(tmp_path, pol)
    try:
        replies = await _exchange(pbg.ExternalProcessorStub(ch), _hdrs(), CARD_BODY)
        err = json.loads(replies[-1].immediate_response.body)["error"]
        assert replies[-1].immediate_response.status.code == 403
        assert err["code"] == "app_blocked" and err["message"] == "Amastan blocks this AI tool on the company network."
    finally:
        await ch.close(); await srv.stop(None); d.cleanup()


def test_out_of_time_follows_the_per_app_cannot_check():
    pol = Policy("v1", "block", 1_048_576, {"chatgpt": AppPolicy("chatgpt", "chat", "check", "open", cannot_check="record")})
    o = server_mod._out_of_time(meta_from_headers(_hdrs()), b"x", pol)
    assert (o.decision.action, o.decision.reason) == ("record", "cannot_check")
    assert server_mod._out_of_time(meta_from_headers(_hdrs(app="other")), b"x", pol).decision.action == "block"


# ---- Plan 5 Task 6: exceptions
from ai_guard.model import AppPolicy, ExceptionRule  # noqa: E402

KEY7 = "tenant:global:swg:source_by_ip:10.0.0.7"
WORD_BODY = b'{"p":"Document confidentiel"}'          # a likely classification hit: warn level, recorded


def _ex(users=("k.amrani",), pcs=(), reasons=("classification",), expires_at=None, id="ex_0a1b2c3d"):
    return ExceptionRule(id, frozenset(users), frozenset(pcs), frozenset(reasons), expires_at or time.time() + 3600)


def _pol(exceptions=(), keywords=()):
    return Policy("v1", "block", 1_048_576, POL.apps, keywords=tuple(keywords), exceptions=tuple(exceptions))


async def _run(tmp_path, policy, body, *, delay=0.0, record=AGENT):
    d, srv, sink, redis, ch = await _guard_with(tmp_path, policy)
    redis.delay, redis.data[KEY7] = delay, record
    try:
        t0 = time.monotonic()
        replies = await _exchange(pbg.ExternalProcessorStub(ch), _hdrs(), body)
        took = time.monotonic() - t0
        await srv.processor.drain()
        return replies, sink.added, redis.keys, took
    finally:
        await ch.close(); await srv.stop(None); d.cleanup()


async def test_the_answer_waits_for_identity_only_when_an_exception_could_change_it(tmp_path):
    # no exception in the policy: no lookup before the answer, even with a 300 ms Redis
    _, added, keys, took = await _run(tmp_path, _pol(), WORD_BODY, delay=0.3)
    assert took < 0.1 and [o.decision.action for _, o, _ in added] == ["record"] and keys == [KEY7]   # the event's lookup
    # a matching exception and a fast Redis: one lookup, the request is allowed with an exception event
    replies, added, keys, _ = await _run(tmp_path, _pol([_ex()]), WORD_BODY)
    assert replies[-1].WhichOneof("response") == "request_body" and keys == [KEY7]
    (_, o, ident), = added
    assert (o.decision.action, o.decision.exception, ident["source"]) == ("allow", "ex_0a1b2c3d", "agent")
    # a matching exception but a 300 ms Redis: the wait stops at 50 ms and the answer is the plain one
    _, added, _, took = await _run(tmp_path, _pol([_ex()]), WORD_BODY, delay=0.3)
    assert took < 0.25 and [(o.decision.action, o.decision.exception) for _, o, _ in added] == [("record", None)]


async def test_the_lookup_is_reused_for_the_event(tmp_path):
    _, added, keys, _ = await _run(tmp_path, _pol([_ex()]), WORD_BODY)
    assert keys == [KEY7] and len(added) == 1
    _, added, keys, _ = await _run(tmp_path, _pol([_ex(users=("someone.else",))]), WORD_BODY)     # looked up, no match
    assert keys == [KEY7] and [o.decision.action for _, o, _ in added] == ["record"] and added[0][2]["source"] == "agent"


async def test_an_exception_never_loosens_a_sure_block_or_a_shared_address(tmp_path):
    pol = _pol([_ex(reasons=("classification", "card_number"))])
    replies, added, keys, took = await _run(tmp_path, pol, CARD_BODY, delay=0.3)
    assert replies[-1].immediate_response.status.code == 403 and took < 0.1     # no loosenable reason: no wait
    assert keys == [KEY7] and added[0][1].decision.exception is None            # the event's own lookup only
    shared = json.dumps({"device_id": "dev-1", "hostname": "PC-FIN-07", "os_user": "k.amrani", "ts": 1,
                         "shared_until": time.time() + 600}).encode()
    _, added, _, _ = await _run(tmp_path, _pol([_ex()]), WORD_BODY, record=shared)
    assert [(o.decision.action, o.decision.exception) for _, o, _ in added] == [("record", None)]
    _, added, _, _ = await _run(tmp_path, _pol([_ex()]), WORD_BODY, record=None)                 # unknown address
    assert [(o.decision.action, o.decision.exception) for _, o, _ in added] == [("record", None)]


async def test_a_preview_hit_never_triggers_the_lookup_before_the_answer(tmp_path):
    rule = KeywordRule("kw_0a1b2c3d", ("projet atlas",), "block", "preview")
    pol = _pol([_ex(reasons=("custom_rule",))], [rule])
    _, added, _, took = await _run(tmp_path, pol, b'{"p":"le projet atlas"}', delay=0.3)
    assert took < 0.1
    (_, o, _), = added
    assert (o.decision.action, o.decision.mode, o.decision.would, o.decision.exception) == ("allow", "preview", "block", None)


async def test_an_enforced_hit_and_a_preview_hit_both_excepted(tmp_path):
    rule = KeywordRule("kw_0a1b2c3d", ("projet atlas",), "warn", "preview")
    pol = _pol([_ex(reasons=("custom_rule", "classification"))], [rule])
    replies, added, keys, _ = await _run(tmp_path, pol, b'{"p":"Document confidentiel, le projet atlas"}')
    assert replies[-1].WhichOneof("response") == "request_body" and keys == [KEY7]
    (_, o, _), = added
    d_ = o.decision
    assert (d_.action, d_.mode, d_.would, d_.exception) == ("allow", "enforce", None, "ex_0a1b2c3d")
    assert d_.rules == ("kw_0a1b2c3d",) and (d_.rules_block, d_.rules_record) == ((), ())


async def test_an_exception_that_does_not_change_the_answer_keeps_each_rules_own_outcome(tmp_path):
    """Row 23 (N1): the excepted keyword rule's hit is loosened, but the classification hit still records the
    request: the answer stands, so the rule keeps its record outcome (its per-rule count) and no exception is named."""
    rule = KeywordRule("kw_0a1b2c3d", ("projet atlas",), "warn", "enforce")
    pol = _pol([_ex(reasons=("custom_rule",))], [rule])
    replies, added, keys, _ = await _run(tmp_path, pol, b'{"p":"Document confidentiel, le projet atlas"}')
    assert replies[-1].WhichOneof("response") == "request_body" and keys == [KEY7]
    (_, o, _), = added
    d_ = o.decision
    assert (d_.action, d_.exception) == ("record", None)
    assert d_.rules == ("kw_0a1b2c3d",) and (d_.rules_block, d_.rules_record) == ((), ("kw_0a1b2c3d",))


async def test_an_incomplete_check_never_waits_for_identity_nor_gets_an_exception(tmp_path):
    app = AppPolicy("chatgpt", "chat", "check", "open", "block")
    pol = Policy("v1", "block", 1_048_576, {"chatgpt": app}, exceptions=(_ex(),))
    d, srv, sink, redis, ch = await _guard_with(tmp_path, pol)
    try:
        hdrs = _hdrs(ct="text/plain; charset=us-ascii")
        t0 = time.monotonic()
        replies = await _exchange(pbg.ExternalProcessorStub(ch), hdrs, 'Document confidentiel été'.encode())
        redis.delay = 0.0
        assert replies[-1].immediate_response.status.code == 403
        await srv.processor.drain()
        (_, o, _), = sink.added
        assert o.decision.exception is None and o.cannot_check
        assert redis.keys == [KEY7]                    # the event's own lookup, none before the answer
        assert time.monotonic() - t0 < 1.0
    finally:
        await ch.close(); await srv.stop(None); d.cleanup()


async def test_a_sure_block_with_an_excepted_hit_never_looks_up_before_answering(tmp_path):
    app = AppPolicy("chatgpt", "chat", "check", "open", "block")
    pol = Policy("v1", "block", 1_048_576, {"chatgpt": app}, exceptions=(_ex(reasons=("classification", "card_number")),))
    d, srv, sink, redis, ch = await _guard_with(tmp_path, pol)
    redis.delay = 0.3
    try:
        t0 = time.monotonic()
        replies = await _exchange(pbg.ExternalProcessorStub(ch), _hdrs(), b'{"p":"Document confidentiel 4111 1111 1111 1111 exp 12/27"}')
        assert replies[-1].immediate_response.status.code == 403 and time.monotonic() - t0 < 0.1
        await srv.processor.drain()
        (_, o, _), = sink.added
        assert o.decision.action == "block" and o.decision.exception is None
    finally:
        await ch.close(); await srv.stop(None); d.cleanup()


# ---- Plan 5 Task 9: the leak drill (the Wasm filter sets x-amastan-drill: ok on a verified marker only)

def test_the_drill_header_counts_only_when_it_says_ok():
    assert meta_from_headers(_hdrs(extra=[("x-amastan-drill", "ok")])).drill is True
    for v in ("OK", "Ok", "ok ", " ok", "1", "true", "", "okay"):
        assert meta_from_headers(_hdrs(extra=[("x-amastan-drill", v)])).drill is False, repr(v)
    assert meta_from_headers(_hdrs()).drill is False
    # The marker itself means nothing here (the filter removes it on every tagged request).
    assert meta_from_headers(_hdrs(extra=[("amastan-drill", "v1.1795800000.0123456789abcdef.00")])).drill is False


async def test_a_drill_request_is_marked_and_not_counted(guard):
    from ai_guard.events import EventSink

    replies = await _exchange(guard.stub, _hdrs(extra=[("x-amastan-drill", "ok")]), CARD_BODY)
    imm = replies[-1].immediate_response
    assert imm.status.code == 403 and json.loads(imm.body)["error"]["code"] == "card_number"   # a drill is checked like any request
    await guard.srv.processor.drain()
    (m, outcome, _ident), = guard.sink.added
    assert m.drill is True and outcome.decision.action == "block"
    # What the real sink makes of it: an event that says drill, and no counter moves.
    sink = EventSink(None)
    sink.add(m, outcome)
    ev, = list(sink._q)
    assert ev["drill"] is True and ev["decision"] == "block"
    assert sink._counts == {}

"""Hunt P2 SIEM round 5: close the gaps named by the round-4 review.

1. P2: events waiting in memory (delivery queue or open batch) when the admin changes the
   destination never reach the new one. Each event carries the destination generation it was
   queued for; live delivery drops events of an older generation, as the replay already does.
2. P3: multicast addresses are refused like loopback and link-local.
3. P3: syslog UDP resolves the host once, refuses the same address classes as the webhook and
   sends the datagrams to the checked address only.
"""

from __future__ import annotations

import asyncio
import json
import socket
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import export_buffer
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.siem_test_worker_harness import run_test_worker
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

KEY = "swg:integrations:log_export"
OLD_URL = "https://old-siem.example/ingest/tok-OLD"
NEW_URL = "https://new-siem.example/hook?token=NEW"
PUBLIC_IP = "203.0.113.10"
SYSLOG_A = {"destination_type": "syslog", "syslog_host": "10.0.0.9", "syslog_port": 514}


def _ev(n: int) -> dict[str, Any]:
    return {"event_type": "block", "url": f"https://queued{n}.example/", "source": {"mongo_id": f"q{n}"}}


class _Resp:
    def __init__(self, status: int) -> None:
        self.status_code = status


class _FakeClient:
    def __init__(self, status: int = 200, on_post=None) -> None:
        self.status = status
        self.on_post = on_post
        self.posts: list[tuple[str, Any]] = []

    async def post(self, url, json=None, content=None, headers=None, timeout=None, extensions=None):  # noqa: A002
        self.posts.append((url, json if json is not None else content))
        if self.on_post is not None:
            self.on_post()
        return _Resp(self.status)


@pytest.fixture
def app_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(tmp_path / "spill.jsonl"))
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", MagicMock(insert_one=AsyncMock()))
    _meta, audit = _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    return {"redis": redis, "auth": {"Authorization": f"Bearer {tok}"}}


@pytest.fixture
def senders(app_env, monkeypatch: pytest.MonkeyPatch):
    """Every webhook name resolves to a public address (the real address check still runs);
    syslog sends are recorded."""

    async def _resolve(host: str, port: int) -> list[str]:
        return [PUBLIC_IP]

    monkeypatch.setattr(siem, "_resolve_all", _resolve)
    syslog: list[tuple[str, int, list[str]]] = []

    async def _syslog(lines, *, host, port):
        syslog.append((host, port, list(lines)))
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    app_env["syslog"] = syslog
    return app_env


def _store(app_env, **cfg) -> None:
    app_env["redis"].kv[KEY] = json.dumps({"enabled": True, "circuit_state": "closed", **cfg})


def _cfg(app_env) -> dict[str, Any]:
    return json.loads(app_env["redis"].kv[KEY])


def _admin_changes(app_env, **changes) -> None:
    """What a destination-changing Save writes: new destination and the next epoch, in one write."""
    cfg = _cfg(app_env)
    cfg.update(changes)
    cfg["destination_epoch"] = int(cfg.get("destination_epoch") or 0) + 1
    app_env["redis"].kv[KEY] = json.dumps(cfg)


def _queue(n: int, start: int = 1) -> list[siem._SiemWorkItem]:
    """Events as the change streams queue them, taken out of the queue as the worker would."""

    async def _go() -> list[siem._SiemWorkItem]:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        for i in range(start, start + n):
            await siem._enqueue_siem_event(q, label="requests(block)", resume_token={"_data": f"t{i}"}, event=_ev(i))
        return [q.get_nowait() for _ in range(q.qsize())]

    return asyncio.run(_go())


def _put(app_env, body: dict) -> dict:
    with TestClient(app_main.app) as client:
        r = client.put("/admin/integrations/log-export", json=body, headers=app_env["auth"])
    assert r.status_code == 200, r.text
    return r.json()


# ---------- 1. P2: the in-memory batch is gated by destination generation ----------


@pytest.mark.parametrize(
    "stored,body",
    [
        # webhook URL replaced
        (
            {"destination_type": "webhook", "webhook_url": OLD_URL},
            {"enabled": True, "destination_type": "webhook", "webhook_url": NEW_URL},
        ),
        # webhook -> syslog
        ({"destination_type": "webhook", "webhook_url": OLD_URL}, {"enabled": True, **SYSLOG_A}),
        # syslog -> webhook
        (
            {**SYSLOG_A, "webhook_url": OLD_URL},
            {"enabled": True, "destination_type": "webhook", "webhook_url": NEW_URL},
        ),
        # syslog host changes
        (SYSLOG_A, {"enabled": True, **SYSLOG_A, "syslog_host": "10.0.0.10"}),
        # syslog port changes
        (SYSLOG_A, {"enabled": True, **SYSLOG_A, "syslog_port": 1514}),
    ],
)
def test_memory_batch_queued_before_a_destination_change_is_never_sent(senders, stored, body) -> None:
    _store(senders, **stored)
    items = _queue(3)
    _put(senders, body)  # admin Save: destination moves to a new generation
    client = _FakeClient()
    asyncio.run(siem._flush_siem_batch(client, items))
    assert client.posts == []
    assert senders["syslog"] == []
    # Dropped, not held for the new destination either.
    assert asyncio.run(export_buffer.spill_waiting_count()) == 0


def test_events_queued_after_the_change_still_go_to_the_new_destination(senders) -> None:
    _store(senders, destination_type="webhook", webhook_url=OLD_URL)
    old = _queue(2)
    _put(senders, {"enabled": True, "destination_type": "webhook", "webhook_url": NEW_URL})
    new = _queue(2, start=10)
    client = _FakeClient()
    asyncio.run(siem._flush_siem_batch(client, old + new))
    assert len(client.posts) == 1
    url, body = client.posts[0]
    assert url.startswith(f"https://{PUBLIC_IP}/hook")
    import gzip

    sent = json.loads(gzip.decompress(body))["events"]
    assert [e["source"]["mongo_id"] for e in sent] == ["q10", "q11"]
    # The generation stamp is internal: it never leaves the box.
    assert all(export_buffer.DEST_EPOCH_KEY not in e for e in sent)


def test_single_event_on_the_wire_carries_no_stamp(senders) -> None:
    _store(senders, destination_type="webhook", webhook_url=OLD_URL, destination_epoch=4)
    client = _FakeClient()
    asyncio.run(siem._flush_siem_batch(client, _queue(1)))
    assert len(client.posts) == 1
    assert export_buffer.DEST_EPOCH_KEY not in client.posts[0][1]


def test_syslog_lines_carry_no_stamp(senders) -> None:
    _store(senders, **SYSLOG_A, destination_epoch=2)
    asyncio.run(siem._flush_siem_batch(_FakeClient(), _queue(2)))
    assert len(senders["syslog"]) == 1
    assert all(export_buffer.DEST_EPOCH_KEY not in line for line in senders["syslog"][0][2])


def test_change_while_the_batch_is_being_sent_does_not_reach_the_new_url(senders, monkeypatch) -> None:
    """The admin saves between the generation check and the URL lookup: nothing goes out."""
    _store(senders, destination_type="webhook", webhook_url=OLD_URL)
    items = _queue(3)
    real_resolve = siem._resolve_webhook_url

    async def _save_lands_now():
        _admin_changes(senders, webhook_url=NEW_URL)
        return await real_resolve()

    monkeypatch.setattr(siem, "_resolve_webhook_url", _save_lands_now)
    client = _FakeClient()
    asyncio.run(siem._flush_siem_batch(client, items))
    assert client.posts == []


def test_failed_old_batch_spilled_after_the_change_is_not_replayed_to_the_new_url(senders) -> None:
    """The old SIEM fails while the admin saves: the events spilled afterwards keep the old
    generation, so the replay to the new destination drops them."""
    _store(senders, destination_type="webhook", webhook_url=OLD_URL)
    items = _queue(3)
    failing_old = _FakeClient(status=503, on_post=lambda: _admin_changes(senders, webhook_url=NEW_URL))
    asyncio.run(siem._flush_siem_batch(failing_old, items))
    cfg = _cfg(senders)
    cfg.update({"circuit_state": "closed", "circuit_retry_at": 0})
    senders["redis"].kv[KEY] = json.dumps(cfg)
    new_siem = _FakeClient()
    asyncio.run(siem._replay_held_events(new_siem))
    assert new_siem.posts == []


def test_queue_full_spill_keeps_the_queued_generation(senders, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SIEM_QUEUE_PUT_TIMEOUT_SECONDS", 0.01)
    _store(senders, destination_type="webhook", webhook_url=OLD_URL, destination_epoch=7)

    async def _go() -> None:
        q: asyncio.Queue = asyncio.Queue(maxsize=1)
        await q.put(None)  # full
        await siem._enqueue_siem_event(q, label="requests(block)", resume_token={"_data": "t"}, event=_ev(1))

    asyncio.run(_go())
    held = asyncio.run(export_buffer.drain_spill_batch())
    assert [e.get(export_buffer.DEST_EPOCH_KEY) for e in held] == [7]


def test_audit_checkpoint_hook_still_delivers_after_a_destination_change(senders, monkeypatch) -> None:
    """The generation gate must not drop events raised for the current destination."""
    _store(senders, destination_type="webhook", webhook_url=NEW_URL, destination_epoch=3)
    posted: list[str] = []

    class _Client(_FakeClient):
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

    client = _Client()
    # Retargeted (W9-1 design §13.1 table, ruled R3 follow-up 4): the hook is gone; a checkpoint
    # event enqueued by the change-stream path after the same destination change (epoch 3) and
    # flushed posts once to the new URL, with no epoch key on the wire.

    async def _go() -> None:
        q: asyncio.Queue = asyncio.Queue(maxsize=10)
        await siem._enqueue_siem_event(
            q, label="admin_audit_checkpoints", resume_token={"_data": "cp1"}, event={"event_type": "audit_checkpoint"}
        )
        await siem._flush_siem_batch(client, [q.get_nowait()])

    asyncio.run(_go())
    posted = [u for u, _b in client.posts]
    assert len(posted) == 1 and posted[0].startswith(f"https://{PUBLIC_IP}/hook")
    assert export_buffer.DEST_EPOCH_KEY not in client.posts[0][1]


# ---------- 2. P3: multicast refused ----------


@pytest.mark.parametrize("addr", ["224.0.0.1", "239.255.255.250", "ff02::1", "ff05::1:3", "::ffff:224.0.0.1"])
def test_multicast_is_refused(addr: str) -> None:
    assert siem._refused_reason(addr) == "a multicast"


@pytest.mark.parametrize("addr", ["224.0.0.1", "ff02::1"])
@pytest.mark.asyncio
async def test_multicast_webhook_gets_no_post(monkeypatch, addr: str) -> None:
    async def _resolve(host: str, port: int) -> list[str]:
        return [addr]

    monkeypatch.setattr(siem, "_resolve_all", _resolve)
    client = _FakeClient()
    ok, status, err = await siem._webhook_post(client, "https://siem.example/hook", [_ev(1)], max_attempts=2)
    assert ok is False and status is None
    assert client.posts == []
    assert "multicast" in err


# ---------- 3. P3: syslog UDP is pinned and checked ----------


class _Resolver:
    """getaddrinfo stand-in: answers ``answers`` in turn (the last one repeats)."""

    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.calls: list[str] = []

    def __call__(self, host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
        self.calls.append(str(host))
        addr = self.answers[min(len(self.calls), len(self.answers)) - 1]
        if ":" in addr:
            return [(socket.AF_INET6, socket.SOCK_DGRAM, 17, "", (addr, int(port or 0), 0, 0))]
        return [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", (addr, int(port or 0)))]


class _Datagrams:
    """Stands in for loop.create_datagram_endpoint: records where datagrams would go, opens no socket."""

    def __init__(self) -> None:
        self.endpoints: list[tuple[str, int]] = []
        self.sent: list[bytes] = []

    def install(self, monkeypatch) -> None:
        rec = self

        class _Transport:
            def sendto(self, data, addr=None):
                rec.sent.append(data)

            def close(self):
                return None

        async def _endpoint(_loop, protocol_factory, local_addr=None, remote_addr=None, **_kw):
            rec.endpoints.append((str(remote_addr[0]), int(remote_addr[1])))
            return _Transport(), protocol_factory()

        loop_cls = type(asyncio.get_running_loop())
        monkeypatch.setattr(loop_cls, "create_datagram_endpoint", _endpoint)


@pytest.mark.asyncio
async def test_syslog_sends_to_the_checked_address(monkeypatch) -> None:
    resolver = _Resolver(PUBLIC_IP, "127.0.0.1")
    monkeypatch.setattr(socket, "getaddrinfo", resolver)
    dg = _Datagrams()
    dg.install(monkeypatch)
    ok = await siem.send_syslog_lines(["a", "b"], host="siem.example", port=514)
    assert ok is True
    assert dg.endpoints == [(PUBLIC_IP, 514)]
    assert len(dg.sent) == 2
    assert resolver.calls == ["siem.example"], "resolve once only"


@pytest.mark.asyncio
async def test_syslog_ipv6_goes_to_the_checked_address(monkeypatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Resolver("2001:db8::10"))
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host="siem.example", port=1514) is True
    assert dg.endpoints == [("2001:db8::10", 1514)]


@pytest.mark.parametrize(
    "answer",
    ["127.0.0.1", "::1", "169.254.169.254", "fd00:ec2::254", "169.254.3.3", "fe80::1", "0.0.0.0", "224.0.0.1", "ff02::1"],
)
@pytest.mark.asyncio
async def test_syslog_to_a_refused_address_sends_nothing(monkeypatch, answer: str) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _Resolver(answer))
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host="siem.example", port=514) is False
    assert dg.endpoints == [] and dg.sent == []


@pytest.mark.asyncio
async def test_syslog_one_bad_answer_among_good_ones_is_refused(monkeypatch) -> None:
    def _two(host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
        return [
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("10.0.0.5", int(port))),
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("127.0.0.1", int(port))),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", _two)
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host="siem.example", port=514) is False
    assert dg.endpoints == []


@pytest.mark.parametrize("host,ok", [("10.0.0.9", True), ("127.0.0.1", False), ("169.254.169.254", False)])
@pytest.mark.asyncio
async def test_syslog_ip_literal_host(monkeypatch, host: str, ok: bool) -> None:
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host=host, port=514) is ok
    assert dg.endpoints == ([(host, 514)] if ok else [])


@pytest.mark.asyncio
async def test_syslog_unresolvable_host_sends_nothing(monkeypatch) -> None:
    def _fail(*_a, **_k):
        raise socket.gaierror(socket.EAI_NONAME, "no such host")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    dg = _Datagrams()
    dg.install(monkeypatch)
    assert await siem.send_syslog_lines(["a"], host="nowhere.example", port=514) is False
    assert dg.endpoints == []


def test_syslog_test_button_to_loopback_sends_nothing(app_env, monkeypatch) -> None:
    """The admin Test for syslog goes through the same check (real resolver, real send).

    Retargeted (ruling W9-1 TEST-BUTTON-RETARGET, §12.3): the exporter's worker sends the Test;
    its named status for a refused send is ``not_sent`` (the route used to say ``error``)."""
    _store(app_env, destination_type="syslog", syslog_host="127.0.0.1", syslog_port=514)
    endpoints: list[Any] = []

    async def _endpoint(_loop, protocol_factory, local_addr=None, remote_addr=None, **_kw):
        endpoints.append(remote_addr)
        raise AssertionError("no datagram may be sent to a refused address")

    import asyncio.base_events as _be

    monkeypatch.setattr(_be.BaseEventLoop, "create_datagram_endpoint", _endpoint)
    body = run_test_worker(monkeypatch, app_env["redis"])
    assert body["status"] == "not_sent", body
    assert str(body.get("error") or "").startswith("refused_address:"), body
    assert endpoints == []

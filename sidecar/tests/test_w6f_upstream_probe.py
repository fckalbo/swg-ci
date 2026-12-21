"""W6F LABA-05 (P1): the appliance checks by itself whether the internet is reachable.

Lab A S38: with the default route blackholed, Health said "all healthy" and no alert fired; the only
gateway probe (swg_synthetic_gateway_up) comes from a manual cron script. ``app.upstream_probe`` runs in
every sidecar (every shipped layout, Community included), stdlib only:

* TCP: a plain connect (no payload) to configured outside addresses, IPv4 literals only, so the TCP
  check does not depend on DNS (default: public resolver addresses on 443, never a customer's site);
* DNS: one query for a fixed name to the proxy's own DNS servers (proxy-dns.json, as Envoy uses);
  NOERROR or NXDOMAIN means the server answers, SERVFAIL / REFUSED / silence means it does not;
* a state file for Health and gauges Prometheus already scrapes (job sidecar).

A check that cannot run never counts as reachable.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import threading
import time
from pathlib import Path

import pytest

try:
    from app import upstream_probe as probe
except ImportError:  # pragma: no cover — laptop `PYTHONPATH=repo` layout
    from sidecar.app import upstream_probe as probe


# --- configuration ---------------------------------------------------------------------------------


def test_default_targets_are_outside_ipv4_literals_on_443():
    targets, problems = probe.parse_tcp_targets(None)
    assert problems == []
    assert targets and all(port == 443 for _h, port in targets)
    for host, _port in targets:
        assert probe.is_outside_ipv4(host), host
    assert probe.parse_tcp_targets("")[0] == targets


def test_targets_parse_and_reject_what_is_not_an_outside_address():
    good, problems = probe.parse_tcp_targets(" 9.9.9.9:443 , 1.0.0.1:80 ")
    assert good == [("9.9.9.9", 443), ("1.0.0.1", 80)]
    assert problems == []
    bad_entries = [
        "10.0.0.1:443",      # private: says nothing about the internet
        "192.168.122.1:443",
        "127.0.0.1:443",
        "100.64.0.1:443",    # carrier-grade NAT
        "169.254.1.1:443",
        "224.0.0.1:443",
        "example.com:443",   # a name would make the TCP check depend on DNS
        "1.1.1.1",           # no port
        "1.1.1.1:0",
        "1.1.1.1:70000",
        "[2606:4700::1111]:443",
        "01.1.1.1:443",      # not a canonical literal
    ]
    good, problems = probe.parse_tcp_targets(",".join(bad_entries))
    assert good == []
    assert len(problems) == len(bad_entries)
    good, problems = probe.parse_tcp_targets("10.0.0.1:443,8.8.4.4:443")
    assert good == [("8.8.4.4", 443)]
    assert len(problems) == 1


def test_dns_name_is_checked():
    assert probe.parse_dns_name(None) == probe.DEFAULT_DNS_NAME
    assert probe.parse_dns_name("Example.ORG.") == "example.org"
    for bad in ("", "localhost", "single", "a..b", "-a.com", "a_b.com", "x" * 64 + ".com", "a b.com",
                ".".join(["abcdefghi"] * 30)):
        assert probe.parse_dns_name(bad) is None, bad


def test_interval_is_bounded():
    assert probe.parse_interval(None) == probe.DEFAULT_INTERVAL_S
    assert probe.parse_interval("1") == probe.MIN_INTERVAL_S
    assert probe.parse_interval("100000") == probe.MAX_INTERVAL_S
    assert probe.parse_interval("45") == 45.0
    assert probe.parse_interval("soon") == probe.DEFAULT_INTERVAL_S


# --- DNS wire format -------------------------------------------------------------------------------


def test_dns_query_is_one_plain_a_question():
    q = probe.build_dns_query("example.com", 0xBEEF)
    qid, flags, qd, an, ns, ar = struct.unpack("!6H", q[:12])
    assert (qid, flags, qd, an, ns, ar) == (0xBEEF, 0x0100, 1, 0, 0, 0)
    assert q[12:] == b"\x07example\x03com\x00" + struct.pack("!2H", 1, 1)


def _reply(query: bytes, rcode: int, *, qid: int | None = None, qr: bool = True) -> bytes:
    real_id = struct.unpack("!H", query[:2])[0]
    flags = (0x8000 if qr else 0) | 0x0100 | 0x0080 | rcode
    return struct.pack("!6H", real_id if qid is None else qid, flags, 1, 0, 0, 0) + query[12:]


def test_dns_reply_parsing():
    q = probe.build_dns_query("example.com", 0x1234)
    assert probe.parse_dns_reply(_reply(q, 0), q) == 0
    assert probe.parse_dns_reply(_reply(q, 3), q) == 3
    assert probe.parse_dns_reply(_reply(q, 2), q) == 2
    assert probe.parse_dns_reply(_reply(q, 0, qid=0x4321), q) is None   # not our query
    assert probe.parse_dns_reply(_reply(q, 0, qr=False), q) is None     # not a reply
    assert probe.parse_dns_reply(b"\x12\x34", q) is None                # short
    other = probe.build_dns_query("example.net", 0x1234)
    assert probe.parse_dns_reply(_reply(other, 0), q) is None           # another question
    assert probe.dns_rcode_answers(0) and probe.dns_rcode_answers(3)
    for rc in (1, 2, 4, 5, None):
        assert not probe.dns_rcode_answers(rc), rc


# --- the checks, on loopback sockets ---------------------------------------------------------------


class _FakeDns:
    """A UDP server on 127.0.0.1 answering with a fixed rcode, or never (rcode None)."""

    def __init__(self, rcode: int | None):
        self.rcode = rcode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.queries: list[bytes] = []
        self._stop = False
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        while not self._stop:
            try:
                data, peer = self.sock.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            self.queries.append(data)
            if self.rcode is not None:
                self.sock.sendto(_reply(data, self.rcode), peer)

    def close(self):
        self._stop = True
        self._t.join(1)
        self.sock.close()


@pytest.mark.asyncio
async def test_tcp_check_reachable_refused_and_silent(monkeypatch):
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        ok = await probe.check_tcp([("127.0.0.1", port)], timeout=1.0)
        assert ok.ok is True
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        refused = await probe.check_tcp([("127.0.0.1", closed_port)], timeout=1.0)
        assert refused.ok is False
        # One answering target is enough.
        either = await probe.check_tcp([("127.0.0.1", closed_port), ("127.0.0.1", port)], timeout=1.0)
        assert either.ok is True
    finally:
        server.close()
        await server.wait_closed()

    async def never(*_a, **_k):
        await asyncio.sleep(30)

    monkeypatch.setattr(probe.asyncio, "open_connection", never)
    t0 = time.monotonic()
    silent = await probe.check_tcp([("192.0.2.1", 443)], timeout=0.3)
    assert silent.ok is False
    assert time.monotonic() - t0 < 2.0
    assert (await probe.check_tcp([], timeout=0.3)).ok is None   # nothing to check: not known


@pytest.mark.asyncio
async def test_tcp_check_sends_nothing():
    got: list[bytes] = []

    async def handler(reader, writer):
        try:
            got.append(await asyncio.wait_for(reader.read(100), 1.0))
        except asyncio.TimeoutError:
            got.append(b"<silent>")
        writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        assert (await probe.check_tcp([("127.0.0.1", port)], timeout=1.0)).ok is True
        await asyncio.sleep(0.3)
    finally:
        server.close()
        await server.wait_closed()
    assert got in ([b""], [b"<silent>"]), got   # no payload: no personal data can leave


@pytest.mark.asyncio
async def test_dns_check_answers_and_failures():
    servers = {rc: _FakeDns(rc) for rc in (0, 3, 2, 5, None)}
    try:
        def at(rc):
            return [("127.0.0.1", servers[rc].port)]

        assert (await probe.check_dns(at(0), "example.com", timeout=0.5)).ok is True
        assert (await probe.check_dns(at(3), "example.com", timeout=0.5)).ok is True    # NXDOMAIN: it answers
        assert (await probe.check_dns(at(2), "example.com", timeout=0.5)).ok is False   # SERVFAIL
        assert (await probe.check_dns(at(5), "example.com", timeout=0.5)).ok is False   # REFUSED
        t0 = time.monotonic()
        assert (await probe.check_dns(at(None), "example.com", timeout=0.5)).ok is False
        assert time.monotonic() - t0 < 3.0
        # Any one of the proxy's servers answering is enough (Envoy uses them all).
        assert (await probe.check_dns(at(None) + at(0), "example.com", timeout=0.5)).ok is True
        assert (await probe.check_dns([], "example.com", timeout=0.5)).ok is None
        assert (await probe.check_dns(at(0), None, timeout=0.5)).ok is None
        q = servers[0].queries[0]
        assert b"\x07example\x03com\x00" in q
    finally:
        for s in servers.values():
            s.close()


def test_proxy_resolvers_come_from_the_proxy_guard_file(tmp_path, monkeypatch):
    guard = tmp_path / "proxy-dns.json"
    monkeypatch.setattr(probe, "GUARD_FILE", guard)
    assert probe.proxy_resolvers() == []
    guard.write_text(json.dumps({"resolvers": [{"address": "10.9.8.7", "port": 53}]}), encoding="utf-8")
    calls = []

    def fake_load(path):
        calls.append(path)
        return json.loads(Path(path).read_text(encoding="utf-8"))

    monkeypatch.setattr(probe, "_load_guard", fake_load)
    assert probe.proxy_resolvers() == [("10.9.8.7", 53)]
    assert calls == [guard]


# --- state, transitions, gauges --------------------------------------------------------------------


def test_classify():
    assert probe.classify(True, True) == "reachable"
    for dns in (True, False, None):
        assert probe.classify(False, dns) == "unreachable"
    assert probe.classify(True, False) == "dns_down"
    assert probe.classify(None, False) == "dns_down"
    assert probe.classify(True, None) == "not_known"
    assert probe.classify(None, True) == "not_known"
    assert probe.classify(None, None) == "not_known"


def _fake_checks(monkeypatch, tcp, dns):
    async def fake_tcp(targets, timeout):
        return probe.Check(tcp, "fake tcp")

    async def fake_dns(resolvers, name, timeout):
        return probe.Check(dns, "fake dns")

    monkeypatch.setattr(probe, "check_tcp", fake_tcp)
    monkeypatch.setattr(probe, "check_dns", fake_dns)
    monkeypatch.setattr(probe, "proxy_resolvers", lambda: [("10.9.8.7", 53)])


def _gauge(name: str, **labels) -> float | None:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value(name, labels or None)


@pytest.mark.asyncio
async def test_probe_once_writes_state_and_keeps_down_since(tmp_path, monkeypatch):
    state = tmp_path / "state.json"
    _fake_checks(monkeypatch, True, True)
    rec = await probe.probe_once(state_path=state, now=1000.0)
    assert rec["state"] == "reachable" and rec["since"] == 1000.0 and rec["checked_at"] == 1000.0
    assert json.loads(state.read_text())["state"] == "reachable"
    assert _gauge("swg_upstream_reachable", check="tcp") == 1.0
    assert _gauge("swg_upstream_reachable", check="dns") == 1.0
    assert _gauge("swg_upstream_probe_last_run_timestamp_seconds") == 1000.0

    _fake_checks(monkeypatch, False, False)
    rec = await probe.probe_once(state_path=state, now=1030.0)
    assert rec["state"] == "unreachable" and rec["since"] == 1030.0
    rec = await probe.probe_once(state_path=state, now=1060.0)
    assert rec["since"] == 1030.0, "down since the first failed run, not the latest"
    assert rec["checked_at"] == 1060.0
    assert _gauge("swg_upstream_reachable", check="tcp") == 0.0

    _fake_checks(monkeypatch, True, False)
    rec = await probe.probe_once(state_path=state, now=1090.0)
    assert rec["state"] == "dns_down" and rec["since"] == 1090.0
    assert _gauge("swg_upstream_reachable", check="tcp") == 1.0
    assert _gauge("swg_upstream_reachable", check="dns") == 0.0

    _fake_checks(monkeypatch, True, True)
    rec = await probe.probe_once(state_path=state, now=1120.0)
    assert rec["state"] == "reachable" and rec["since"] == 1120.0


@pytest.mark.asyncio
async def test_a_check_that_cannot_run_never_reads_as_reachable(tmp_path, monkeypatch):
    state = tmp_path / "state.json"
    _fake_checks(monkeypatch, True, True)
    await probe.probe_once(state_path=state, now=2000.0)
    _fake_checks(monkeypatch, True, None)   # e.g. proxy-dns.json unreadable
    rec = await probe.probe_once(state_path=state, now=2030.0)
    assert rec["state"] == "not_known"
    # The run is not complete: the "last run" gauge does not move, so the not-running alert can fire.
    assert _gauge("swg_upstream_probe_last_run_timestamp_seconds") == 2000.0
    row = probe.health_row(state_path=state, now=2031.0)
    assert row["status"] == "unknown"


def test_state_file_is_written_atomically_and_readable_by_other_workers(tmp_path):
    state = tmp_path / "state.json"
    probe.write_state({"state": "reachable", "since": 1.0, "checked_at": 1.0}, state)
    assert json.loads(state.read_text())["state"] == "reachable"
    assert not [p for p in tmp_path.iterdir() if p.name != "state.json"]
    assert probe.read_state(tmp_path / "absent.json") is None
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    assert probe.read_state(tmp_path / "bad.json") is None


def test_one_prober_per_container(tmp_path):
    lock = tmp_path / "probe.lock"
    first = probe.ProbeLock(lock)
    second = probe.ProbeLock(lock)
    try:
        assert first.acquire() is True
        assert second.acquire() is False
        assert first.acquire() is True   # held: stays the prober
    finally:
        first.release()
    assert second.acquire() is True
    second.release()


# --- Health ----------------------------------------------------------------------------------------


def _write(tmp_path, **rec):
    state = tmp_path / "state.json"
    base = {"interval_s": 30.0, "tcp": {"ok": True, "detail": ""}, "dns": {"ok": True, "detail": ""}}
    probe.write_state({**base, **rec}, state)
    return state


def test_health_row_reachable(tmp_path):
    state = _write(tmp_path, state="reachable", since=1000.0, checked_at=1500.0)
    row = probe.health_row(state_path=state, now=1510.0)
    assert row["id"] == "internet"
    assert row["name"] == "Internet / upstream"
    assert row["status"] == "healthy"
    assert row["detail"] == "reachable"
    assert row["checked_at"].startswith("1970-01-01T00:25:00")


def test_health_row_unreachable_since(tmp_path):
    state = _write(tmp_path, state="unreachable", since=1000.0, checked_at=1500.0,
                   tcp={"ok": False, "detail": "x"})
    row = probe.health_row(state_path=state, now=1510.0)
    assert row["status"] == "unhealthy"
    assert row["detail"] == "unreachable"
    assert row["since"].startswith("1970-01-01T00:16:40")


def test_health_row_dns_not_answering(tmp_path):
    state = _write(tmp_path, state="dns_down", since=1000.0, checked_at=1500.0)
    row = probe.health_row(state_path=state, now=1510.0)
    assert row["status"] == "unhealthy"
    assert row["detail"] == "dns_not_answering"
    assert row["since"]


def test_health_row_never_green_without_a_fresh_check(tmp_path):
    row = probe.health_row(state_path=tmp_path / "absent.json", now=1000.0)
    assert (row["status"], row["detail"]) == ("unknown", "not_checked_yet")
    state = _write(tmp_path, state="reachable", since=1000.0, checked_at=1000.0)
    row = probe.health_row(state_path=state, now=1000.0 + 30 * 3 + 121)
    assert (row["status"], row["detail"]) == ("unknown", "check_stale")
    state = _write(tmp_path, state="not_known", since=1000.0, checked_at=1000.0)
    row = probe.health_row(state_path=state, now=1001.0)
    assert (row["status"], row["detail"]) == ("unknown", "check_not_set_up")


def test_health_details_entry(tmp_path):
    up = _write(tmp_path, state="reachable", since=1000.0, checked_at=1500.0)
    assert probe.health_detail(state_path=up, now=1501.0) == {"healthy": True}
    down = _write(tmp_path, state="unreachable", since=1000.0, checked_at=1500.0)
    assert probe.health_detail(state_path=down, now=1501.0) == {"healthy": False, "message": "unreachable"}
    unknown = probe.health_detail(state_path=tmp_path / "absent.json", now=1501.0)
    assert unknown["healthy"] is None


def test_started_on_every_worker_without_redis():
    """The loop starts in the lifespan beside the edition gauges (every worker, Redis or not); the
    file lock picks one prober per container."""
    import inspect

    try:
        from app import main as main_mod
    except ImportError:  # pragma: no cover
        from sidecar.app import main as main_mod
    src = inspect.getsource(main_mod.lifespan)
    assert "upstream_probe" in src and "start_background_task" in src
    leader = inspect.getsource(main_mod._start_leader_background_workers)
    assert "upstream_probe" not in leader

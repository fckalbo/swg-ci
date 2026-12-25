"""W9-1: TLS syslog (RFC 5425), customer CA, optional client certificate, privacy filter.

Written before the code (design: docs/design/w9-1-siem-tls.md). Each test must fail on 6c46734a.

Harness (design §9):
- The TLS receiver binds 127.0.0.1 only. Certificates come from ``cryptography`` (no download).
- The SIEM name resolves through a stub on ``_resolve_all`` to a TEST-NET-3 address, so the real
  ``_refused_reason`` runs unpatched. The event loop's ``create_connection`` records the address,
  port and TLS server name it is asked for, then dials the fixture: the connection goes to the
  checked address with the configured name as SNI.
- ``create_datagram_endpoint`` is recorded, so no UDP packet leaves and a TLS destination is shown
  never to fall back to UDP.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import termios
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import export_buffer
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

KEY = "swg:integrations:log_export"
NAME = "siem.w9.test"
FAKE_IP = "203.0.113.10"  # TEST-NET-3: passes the real address check, never routed
TLS_PORT = 6514
# R3 item 4: every real send is gated on a ready management egress whenever SWG_MGMT_IP is set.
# The env fixture writes the ready state the host firewall would write (design §12.4, §13.4).
MGMT_TEST = "10.0.2.15"
EGRESS_SUBNET_TEST = "172.31.4.0/28"
ROOT = Path(__file__).resolve().parents[2]

# RFC 5424 header as the design fixes it: APP-NAME amastan, PROCID "-", STRUCTURED-DATA "-".
_RFC5424 = re.compile(
    rb"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) amastan - (?P<msgid>\S+) - (?P<msg>.*)$", re.S
)


# ---------- certificates (cryptography, in memory) ----------


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem_cert(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _pem_key(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _make_ca(cn: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_leaf(ca_key, ca_cert, *, dns=(), ips=(), days=(-1, 30), client=False):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    sans: list[x509.GeneralName] = [x509.DNSName(d) for d in dns]
    import ipaddress

    sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name((dns or ips or ("client",))[0]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + dt.timedelta(days=days[0]))
        .not_valid_after(now + dt.timedelta(days=days[1]))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    cert = builder.sign(ca_key, hashes.SHA256())
    return SimpleNamespace(key=key, cert=cert, cert_pem=_pem_cert(cert), key_pem=_pem_key(key))


def _fp(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _same_fp(shown: Any, cert: x509.Certificate) -> bool:
    return isinstance(shown, str) and shown.replace(":", "").lower() == _fp(cert)


@pytest.fixture(scope="module")
def pki():
    ca_a_key, ca_a = _make_ca("W9 test CA A")
    ca_b_key, ca_b = _make_ca("W9 test CA B")
    client_ca_key, client_ca = _make_ca("W9 test client CA")
    return SimpleNamespace(
        ca_a=ca_a,
        ca_a_pem=_pem_cert(ca_a),
        ca_b=ca_b,
        ca_b_pem=_pem_cert(ca_b),
        client_ca_pem=_pem_cert(client_ca),
        good=_make_leaf(ca_a_key, ca_a, dns=[NAME]),
        good_ip=_make_leaf(ca_a_key, ca_a, ips=["127.0.0.1"]),
        wrong_ca=_make_leaf(ca_b_key, ca_b, dns=[NAME]),
        expired=_make_leaf(ca_a_key, ca_a, dns=[NAME], days=(-10, -1)),
        wrong_name=_make_leaf(ca_a_key, ca_a, dns=["other.w9.test"]),
        client=_make_leaf(client_ca_key, client_ca, client=True),
    )


# ---------- TLS receiver: 127.0.0.1 only, RFC 5425 octet-counted frames ----------


class _Receiver:
    def __init__(
        self,
        tmp_path: Path,
        leaf,
        *,
        client_ca_pem: str | None = None,
        close_after: int | None = None,
        abortive: bool = False,
        num_tickets: int | None = None,
    ):
        n = id(self)
        cert_f, key_f = tmp_path / f"recv-{n}.crt", tmp_path / f"recv-{n}.key"
        cert_f.write_text(leaf.cert_pem)
        key_f.write_text(leaf.key_pem)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(str(cert_f), str(key_f))
        if client_ca_pem:
            self.ctx.verify_mode = ssl.CERT_REQUIRED
            self.ctx.load_verify_locations(cadata=client_ca_pem)
        if num_tickets is not None:
            self.ctx.num_tickets = num_tickets
        # abortive: the receiver resets the connection right after the handshake, whatever its
        # outcome (SO_LINGER 0, so the close is an RST every time): a refusal is the TLS alert then
        # the reset; a good handshake is a reset with no alert. ``closed`` is set once it is done.
        self.abortive = abortive
        self.closed = threading.Event()
        self.close_after = close_after
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        self.connections: list[list[bytes]] = []
        self.leftover: list[bytes] = []
        self.handshake_errors: list[str] = []
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        t = threading.Thread(target=self._serve, daemon=True)
        t.start()
        self._threads.append(t)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            index = self.accepted
            self.accepted += 1
            t = threading.Thread(target=self._handle, args=(conn, index), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle(self, conn: socket.socket, index: int) -> None:
        conn.settimeout(5)
        if self.abortive:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try:
            tls = self.ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            self.handshake_errors.append(repr(exc))
            conn.close()
            self.closed.set()
            return
        if self.abortive:
            tls.close()  # no close_notify, no alert: a bare reset
            self.closed.set()
            return
        frames: list[bytes] = []
        self.connections.append(frames)
        buf = b""
        tls.settimeout(0.1)
        try:
            while not self._stop.is_set():
                try:
                    data = tls.recv(65536)
                except socket.timeout:
                    continue
                except (ssl.SSLError, OSError) as exc:
                    self.handshake_errors.append(repr(exc))
                    break
                if not data:
                    break
                buf += data
                while True:
                    m = re.match(rb"(\d+) ", buf)
                    if not m:
                        break
                    size = int(m.group(1))
                    if len(buf) < m.end() + size:
                        break
                    frames.append(buf[m.end() : m.end() + size])
                    buf = buf[m.end() + size :]
                    if self.close_after is not None and index == 0 and len(frames) >= self.close_after:
                        tls.close()  # the receiver goes away in the middle of the batch
                        return
        finally:
            self.leftover.append(buf)
            try:
                tls.close()
            except OSError:
                pass

    def all_frames(self) -> list[bytes]:
        return [f for c in self.connections for f in c]

    def wait(self, predicate, timeout: float = 5.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if predicate():
                return True
            time.sleep(0.02)
        return predicate()

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()
        for t in self._threads:
            t.join(timeout=2)


@pytest.fixture
def receivers(tmp_path: Path):
    made: list[_Receiver] = []

    def _make(leaf, **kw) -> _Receiver:
        r = _Receiver(tmp_path, leaf, **kw)
        made.append(r)
        return r

    yield _make
    for r in made:
        r.stop()


# ---------- network seams: resolver stub, connect redirect, datagram recorder ----------


@pytest.fixture
def net(monkeypatch: pytest.MonkeyPatch):
    rec = SimpleNamespace(connects=[], datagram_endpoints=[], datagrams=[], target_port=None)
    real_resolve = siem._resolve_all

    async def _resolve(host: str, port: int) -> list[str]:
        if host == NAME:
            return [FAKE_IP]
        return await real_resolve(host, port)

    # raising=True (default): if the guard is renamed this stub fails instead of doing nothing.
    monkeypatch.setattr(siem, "_resolve_all", _resolve)

    base = asyncio.base_events.BaseEventLoop
    real_cc = base.create_connection

    async def _create_connection(self, protocol_factory, host=None, port=None, **kw):
        if host == FAKE_IP:
            rec.connects.append((host, port, kw.get("server_hostname")))
            if rec.target_port is None:
                raise ConnectionRefusedError(111, "no test receiver")
            return await real_cc(self, protocol_factory, "127.0.0.1", rec.target_port, **kw)
        return await real_cc(self, protocol_factory, host, port, **kw)

    class _Dgram:
        def sendto(self, data, addr=None):
            rec.datagrams.append(bytes(data))

        def close(self):
            return None

    async def _datagram_endpoint(self, protocol_factory, local_addr=None, remote_addr=None, **_kw):
        rec.datagram_endpoints.append((str(remote_addr[0]), int(remote_addr[1])))
        return _Dgram(), protocol_factory()

    monkeypatch.setattr(base, "create_connection", _create_connection)
    monkeypatch.setattr(base, "create_datagram_endpoint", _datagram_endpoint)
    return rec


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tmp_jwt_files, net):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "SIEM_EXPORT_SPILL_PATH", str(tmp_path / "spill.jsonl"))
    ready = tmp_path / "egress-ready.json"
    ready.write_text(
        json.dumps({"state": "ready", "src": MGMT_TEST, "iface": "ens3", "subnet": EGRESS_SUBNET_TEST}),
        encoding="utf-8",
    )
    monkeypatch.setenv("SWG_MGMT_IP", MGMT_TEST)
    monkeypatch.setenv("SWG_MGMT_EGRESS", "on")  # R4e: set by the mgmt-egress overlay only
    monkeypatch.setenv("SWG_MGMT_EGRESS_SUBNET", EGRESS_SUBNET_TEST)
    monkeypatch.setenv("SIEM_MGMT_EGRESS_STATE", str(ready))
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_BACKOFF_BASE_SEC", 0.01)
    redis = PolicyRedis()
    _complete_fake_redis(redis)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "siem_dead_letter_collection", MagicMock(insert_one=AsyncMock()))
    _meta, audit = _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    return SimpleNamespace(redis=redis, audit=audit, auth={"Authorization": f"Bearer {tok}"}, net=net)


def _complete_fake_redis(redis) -> None:
    """Test harness: the shared FakeRedis lacks INCRBY (export_buffer._incr_dropped swallows the
    AttributeError, so dropped_total would never move) and RPOP (the exporter's Test worker)."""
    if not hasattr(redis, "incrby"):

        async def incrby(key: str, n: int = 1) -> int:
            value = int(redis.kv.get(key) or 0) + int(n)
            redis.kv[key] = str(value)
            return value

        redis.incrby = incrby
    add_rpop(redis)


def _same_target(posted: str, url: str) -> bool:
    """The webhook is posted to the checked IP with the name kept for TLS (round 4 pinning), so
    compare scheme, path and query, and accept the name or the pinned test address as host."""
    a, b = urlsplit(posted), urlsplit(url)
    return (a.scheme, a.path, a.query) == (b.scheme, b.path, b.query) and a.hostname in (b.hostname, FAKE_IP)


def _store(env, **cfg) -> None:
    env.redis.kv[KEY] = json.dumps({"enabled": True, "circuit_state": "closed", **cfg})


def _cfg(env) -> dict[str, Any]:
    return json.loads(env.redis.kv[KEY])


def _tls_cfg(ca_pem: str, **kw) -> dict[str, Any]:
    return {
        "destination_type": "syslog",
        "syslog_transport": "tls",
        "syslog_host": NAME,
        "syslog_port": TLS_PORT,
        "syslog_ca_pem": ca_pem,
        "format": "json",
        **kw,
    }


def _put(env, body: dict, expect: int = 200):
    with TestClient(app_main.app) as client:
        r = client.put("/admin/integrations/log-export", json=body, headers=env.auth)
    assert r.status_code == expect, r.text
    return r


def _get(env) -> dict[str, Any]:
    with TestClient(app_main.app) as client:
        r = client.get("/admin/integrations/log-export", headers=env.auth)
    assert r.status_code == 200, r.text
    return r.json()


def _ev(n: int, **kw) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "timestamp": f"2026-12-22T10:00:{n % 60:02d}+00:00",
        "event_type": "block",
        "url": f"https://queued{n}.example/",
        "tenant_id": "global",
        "user_id": "anonymous",
        "verdict": "block",
        "details": {},
        "source": {"collection": "requests", "mongo_id": f"q{n}"},
        **kw,
    }


def _queue(events: list[dict[str, Any]]) -> list[siem._SiemWorkItem]:
    """Events as the change streams queue them (stamped with the current destination generation)."""

    async def _go() -> list[siem._SiemWorkItem]:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        for i, ev in enumerate(events):
            await siem._enqueue_siem_event(q, label="requests(block)", resume_token={"_data": f"t{i}"}, event=ev)
        return [q.get_nowait() for _ in range(q.qsize())]

    return asyncio.run(_go())


def _waiting() -> int:
    return asyncio.run(export_buffer.spill_waiting_count())


def _parse(frame: bytes) -> re.Match:
    m = _RFC5424.match(frame)
    assert m, f"not an RFC 5424 message: {frame[:120]!r}"
    return m


# ---------- framing (golden) ----------


def test_framing_golden_octet_counted_rfc5424() -> None:
    from sidecar.app.integrations.siem_format import syslog_frame_5425

    body = '{"user":"مريم","n":1}'  # non-ASCII: the count is octets, not characters
    frame = syslog_frame_5425(
        body, severity=2, timestamp="2026-12-22T10:00:00+00:00", hostname="amastan", msgid="notification"
    )
    msg = '<130>1 2026-12-22T10:00:00+00:00 amastan amastan - notification - ' + body
    assert frame == f"{len(msg.encode('utf-8'))} ".encode() + msg.encode("utf-8")


def test_framing_golden_has_no_1200_character_cut() -> None:
    from sidecar.app.integrations.siem_format import syslog_frame_5425

    body = "x" * 5000
    frame = syslog_frame_5425(body, severity=5, timestamp="2026-12-22T10:00:00+00:00", hostname="amastan", msgid="block")
    assert frame.endswith(body.encode())
    assert b"..." not in frame


def test_severity_is_taken_from_the_event() -> None:
    from sidecar.app.integrations.siem_format import event_syslog_severity

    assert event_syslog_severity({"event_type": "notification", "details": {"severity": "critical"}}) == 2
    assert event_syslog_severity({"event_type": "notification", "details": {"severity": "warning"}}) == 4
    assert event_syslog_severity({"event_type": "block", "details": {}}) == 4
    assert event_syslog_severity({"event_type": "gap", "details": {}}) == 4


# ---------- TLS delivery ----------


def test_tls_good_ca_right_name_delivers_octet_counted_frames(env, pki, receivers) -> None:
    recv = receivers(pki.good)
    env.net.target_port = recv.port
    # R3 item 3: the excerpt is sent only with user codes and no-path both OFF.
    _store(env, **_tls_cfg(pki.ca_a_pem, privacy_user_code=False, privacy_no_url_path=False))
    long_ev = _ev(1, details={"page_text_excerpt": "x" * 1990})
    note = _ev(
        2,
        event_type="notification",
        verdict="open",
        details={"severity": "critical", "name": "w9.test", "state": "open"},
        source={"collection": "notifications_inbox", "mongo_id": "n2"},
    )
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), [long_ev, note]))
    assert ok is True
    assert env.net.datagram_endpoints == [], "a TLS destination must never fall back to UDP"
    assert env.net.connects and env.net.connects[0] == (FAKE_IP, TLS_PORT, NAME), env.net.connects
    assert recv.wait(lambda: len(recv.all_frames()) >= 2)
    frames = recv.all_frames()
    assert len(frames) == 2
    first, second = _parse(frames[0]), _parse(frames[1])
    sent = json.loads(first.group("msg"))
    assert sent["details"]["page_text_excerpt"] == "x" * 1990, "no 1,200-character cut"
    assert first.group("msgid") == b"block"
    assert first.group("ts") == long_ev["timestamp"].encode()
    assert second.group("pri") == b"130", "severity critical passes through (local0 * 8 + 2)"
    assert all(siem.DEST_EPOCH_KEY.encode() not in f for f in frames)


@pytest.mark.parametrize(
    "case,code",
    [
        ("wrong_ca", "tls_untrusted_ca"),
        ("expired", "tls_expired"),
        ("wrong_name", "tls_name_mismatch"),
        ("client_cert_missing", "tls_client_cert_required"),
    ],
)
def test_tls_refusal_sends_nothing_trips_named_and_spills(
    env, pki, receivers, monkeypatch: pytest.MonkeyPatch, case: str, code: str
) -> None:
    leaf = {"wrong_ca": pki.wrong_ca, "expired": pki.expired, "wrong_name": pki.wrong_name}.get(case, pki.good)
    if case == "client_cert_missing":
        # RULING (CTO) W9 SIEM NAMING P1: the receiver's alert and reset land before the first write,
        # as in the sibling tests below. The natural race is covered, for safety only, by
        # test_tls_client_cert_missing_natural_race_is_always_safe.
        recv = receivers(leaf, client_ca_pem=pki.client_ca_pem, abortive=True)
        _hold_until_reset_landed(monkeypatch, recv, queued=True)
    else:
        recv = receivers(leaf)
    env.net.target_port = recv.port
    _store(env, **_tls_cfg(pki.ca_a_pem))
    events = [_ev(1), _ev(2), _ev(3)]
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), events))
    assert ok is False
    time.sleep(0.3)
    assert recv.all_frames() == [], "nothing may reach a receiver whose certificate does not verify"
    assert env.net.datagram_endpoints == []
    cfg = _cfg(env)
    assert cfg["circuit_state"] == "open"
    assert code in str(cfg.get("last_error")), cfg.get("last_error")
    assert _waiting() == 3, "refused events are held for replay, not lost"


# ---------- the trip is named by what the receiver said, not by timing ----------

_TCP_CLOSE = 7  # linux/tcp_states.h: the peer's reset has been received


def _hold_until_reset_landed(monkeypatch: pytest.MonkeyPatch, recv: _Receiver, *, queued: bool) -> list[dict]:
    """After the client handshake returns, and before the product's first write, wait until the
    receiver has reset the connection and the client's kernel holds that reset (TCP state CLOSE),
    with the receiver's bytes still unread (``queued``) or none. A wait on a condition with a
    deadline, not a timer: the order "alert and reset first, then the first write" holds every time."""
    seen: list[dict] = []
    inner = asyncio.base_events.BaseEventLoop.create_connection  # the ``net`` seam

    async def _create_connection(self, protocol_factory, host=None, port=None, **kw):
        transport, protocol = await inner(self, protocol_factory, host, port, **kw)
        if host == FAKE_IP:
            fd = transport.get_extra_info("socket").fileno()
            end = time.monotonic() + 5.0
            while True:
                unread = struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, b"\0" * 4))[0]
                state = _tcp_state(fd)
                if recv.closed.is_set() and state == _TCP_CLOSE and (unread > 0) == queued:
                    break
                if time.monotonic() > end:
                    pytest.fail(
                        f"reset not landed before the first write: closed={recv.closed.is_set()} "
                        f"state={state} unread={unread}"
                    )
                time.sleep(0.005)
            seen.append({"unread": unread, "state": state})
        return transport, protocol

    monkeypatch.setattr(asyncio.base_events.BaseEventLoop, "create_connection", _create_connection)
    return seen


def _tcp_state(fd: int) -> int:
    dup = socket.socket(fileno=os.dup(fd))
    try:
        return dup.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)[0]
    finally:
        dup.close()


def test_tls_client_cert_required_is_named_when_alert_and_reset_come_before_the_first_write(
    env, pki, receivers, monkeypatch: pytest.MonkeyPatch
) -> None:
    recv = receivers(pki.good, client_ca_pem=pki.client_ca_pem, abortive=True)
    env.net.target_port = recv.port
    seen = _hold_until_reset_landed(monkeypatch, recv, queued=True)
    _store(env, **_tls_cfg(pki.ca_a_pem))
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1), _ev(2), _ev(3)]))
    assert ok is False
    assert seen and seen[0]["unread"] > 0, seen
    assert recv.all_frames() == []
    cfg = _cfg(env)
    assert cfg["circuit_state"] == "open"
    assert "tls_client_cert_required" in str(cfg.get("last_error")), cfg.get("last_error")
    assert _waiting() == 3


# 20 runs: on this fix the strict name lost the race in 5 of 20 isolated runs (about one in four),
# so 20 runs reach the write-failure path with probability about 1 - 0.75**20 > 99.6%, in at
# least 6 s of wall time (each run is one handshake plus the 0.3 s receiver wait; about 15 s
# measured on a loaded host).
NATURAL_RACE_RUNS = 20


@pytest.mark.parametrize("run", range(NATURAL_RACE_RUNS))
def test_tls_client_cert_missing_natural_race_is_always_safe(env, pki, receivers, run: int) -> None:
    """No hold: the receiver's alert and reset race the first write as they do in production.
    Which name the trip gets depends on that race (the product does not promise it inside the
    window), so only the safety is asserted, every run: nothing sent, circuit open, events
    spilled, a trip named."""
    recv = receivers(pki.good, client_ca_pem=pki.client_ca_pem)
    env.net.target_port = recv.port
    _store(env, **_tls_cfg(pki.ca_a_pem))
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1), _ev(2), _ev(3)]))
    assert ok is False
    time.sleep(0.3)
    assert recv.all_frames() == [], "nothing may reach a receiver that refused the client"
    assert env.net.datagram_endpoints == []
    cfg = _cfg(env)
    assert cfg["circuit_state"] == "open"
    assert str(cfg.get("last_error") or "").strip(), cfg.get("last_error")
    assert _waiting() == 3, "refused events are held for replay, not lost"


@pytest.mark.parametrize("tickets", [2, 0], ids=["session_tickets_queued", "nothing_queued"])
def test_tls_reset_with_no_alert_stays_econnreset(
    env, pki, receivers, monkeypatch: pytest.MonkeyPatch, tickets: int
) -> None:
    """A good handshake, then a bare reset: no alert ever arrived, so the honest name is the reset."""
    recv = receivers(pki.good, abortive=True, num_tickets=tickets)
    env.net.target_port = recv.port
    seen = _hold_until_reset_landed(monkeypatch, recv, queued=tickets > 0)
    _store(env, **_tls_cfg(pki.ca_a_pem))
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)]))
    assert ok is False
    assert seen, "the hold did not run"
    assert recv.all_frames() == []
    err = str(_cfg(env).get("last_error"))
    assert "ECONNRESET" in err and "tls_" not in err, err
    assert _waiting() == 1


def test_tls_real_loopback_target_is_refused_with_a_named_error(env, pki, receivers) -> None:
    """No stub on this name: 127.0.0.1 goes through the real address check and is refused."""
    recv = receivers(pki.good_ip)
    _store(env, **_tls_cfg(pki.ca_a_pem, syslog_host="127.0.0.1", syslog_port=recv.port))
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)]))
    assert ok is False
    time.sleep(0.2)
    assert recv.accepted == 0
    assert env.net.datagram_endpoints == []
    assert "loopback" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")


def test_tls_client_cert_from_put_is_presented(env, pki, receivers) -> None:
    recv = receivers(pki.good, client_ca_pem=pki.client_ca_pem)
    env.net.target_port = recv.port
    _put(
        env,
        {
            "enabled": True,
            **_tls_cfg(pki.ca_a_pem),
            "syslog_client_cert_pem": pki.client.cert_pem,
            "syslog_client_key_pem": pki.client.key_pem,
        },
    )
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([_ev(1)])))
    assert recv.wait(lambda: len(recv.all_frames()) == 1), recv.handshake_errors
    assert env.net.datagram_endpoints == []


# ---------- Q2: TLS without an uploaded CA uses the system store, still fully verified ----------


@pytest.fixture
def system_store(pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """OpenSSL's default store, as the image has it, made of CA A only (SSL_CERT_FILE / SSL_CERT_DIR
    are read by set_default_verify_paths). CA B and the host's own store are not in it."""
    bundle = tmp_path / "system-store.pem"
    bundle.write_text(pki.ca_a_pem, encoding="utf-8")
    empty = tmp_path / "no-cert-dir"
    empty.mkdir()
    monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
    monkeypatch.setenv("SSL_CERT_DIR", str(empty))
    return bundle


def _tls_cfg_no_ca(**kw) -> dict[str, Any]:
    cfg = _tls_cfg("", **kw)
    cfg.pop("syslog_ca_pem")
    return cfg


def test_tls_context_without_a_ca_is_the_system_store_fully_verified() -> None:
    from sidecar.app.integrations import siem_tls

    ctx = siem_tls.build_client_context(None)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_tls_without_a_ca_delivers_to_a_leaf_the_system_store_trusts(env, pki, receivers, system_store) -> None:
    recv = receivers(pki.good)
    env.net.target_port = recv.port
    _put(env, {"enabled": True, **_tls_cfg_no_ca()})
    got = _get(env)
    assert got.get("syslog_trust") == "system_store", got
    assert not got.get("syslog_ca_fingerprint_sha256")
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([_ev(1)])))
    assert recv.wait(lambda: len(recv.all_frames()) == 1), recv.handshake_errors
    assert env.net.datagram_endpoints == []


@pytest.mark.parametrize("case,code", [("wrong_ca", "tls_untrusted_ca"), ("wrong_name", "tls_name_mismatch")])
def test_tls_without_a_ca_still_refuses(env, pki, receivers, system_store, case: str, code: str) -> None:
    recv = receivers(getattr(pki, case))
    env.net.target_port = recv.port
    _store(env, **_tls_cfg_no_ca())
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    time.sleep(0.3)
    assert recv.all_frames() == []
    assert env.net.datagram_endpoints == [], "no fallback to UDP"
    assert code in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1


def test_get_names_the_trust_anchor(env, pki) -> None:
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_a_pem)})
    assert _get(env).get("syslog_trust") == "custom_ca"
    _put(env, {"enabled": True, **_tls_cfg_no_ca(), "clear_syslog_ca": True})
    assert _get(env).get("syslog_trust") == "system_store"


# ---------- Q12: RFC 5424 HOSTNAME per destination ----------


def test_syslog_hostname_defaults_to_amastan_and_is_sent(env, pki, receivers) -> None:
    recv = receivers(pki.good)
    env.net.target_port = recv.port
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_a_pem)})
    assert _get(env).get("syslog_hostname") == "amastan"
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_a_pem), "syslog_hostname": "soc-edge-01"})
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([_ev(1)])))
    assert recv.wait(lambda: len(recv.all_frames()) == 1), recv.handshake_errors
    assert _parse(recv.all_frames()[0]).group("host") == b"soc-edge-01"


@pytest.mark.parametrize("bad", ["", "has space", "x" * 256, "h\u00f4te", "tab\there"])
def test_syslog_hostname_must_be_printable_ascii(env, pki, bad: str) -> None:
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_a_pem), "syslog_hostname": bad}, expect=422)
    assert KEY not in env.redis.kv


# ---------- Q6: webhook URL encrypted at rest ----------


def test_webhook_url_is_encrypted_at_rest(env) -> None:
    url = f"https://{NAME}/hook/tenant-7?token=s3cr3t-w9"
    _put(env, {"enabled": True, "destination_type": "webhook", "webhook_url": url})
    raw = env.redis.kv[KEY]
    assert "s3cr3t-w9" not in raw and "/hook/tenant-7" not in raw, "the stored URL is not the URL"
    assert json.loads(raw)["webhook_url"].startswith("enc:v1:")
    got = _get(env)
    assert got.get("webhook_url_set") is True
    assert "s3cr3t-w9" not in json.dumps(got)
    client = _FakeHttp()
    asyncio.run(siem._flush_siem_batch(client, _queue([_ev(1)])))
    assert client.posts and _same_target(client.posts[0][0], url), "forwarding decrypts it"


def test_a_clear_legacy_webhook_url_is_read_then_encrypted_at_the_next_save(env) -> None:
    url = f"https://{NAME}/legacy?token=old-w9"
    _store(env, destination_type="webhook", webhook_url=url)
    client = _FakeHttp()
    asyncio.run(siem._flush_siem_batch(client, _queue([_ev(1)])))
    assert client.posts and _same_target(client.posts[0][0], url), client.posts[:1]
    _put(env, {"enabled": True, "destination_type": "webhook", "format": "json"})
    raw = env.redis.kv[KEY]
    assert "old-w9" not in raw and json.loads(raw)["webhook_url"].startswith("enc:v1:")


def test_an_http_webhook_is_marked_not_encrypted(env) -> None:
    _put(env, {"enabled": True, "destination_type": "webhook", "webhook_url": f"http://{NAME}/hook"})
    assert _get(env).get("not_encrypted") is True
    _put(env, {"enabled": True, "destination_type": "webhook", "webhook_url": f"https://{NAME}/hook"})
    assert _get(env).get("not_encrypted") is False


def test_receiver_closing_mid_batch_replays_the_whole_batch_once(env, pki, receivers) -> None:
    recv = receivers(pki.good, close_after=3)
    env.net.target_port = recv.port
    _store(env, **_tls_cfg(pki.ca_a_pem))
    events = [_ev(i) for i in range(1, 11)]
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), events))
    assert ok is False, "a batch is sent only when the connection is still up after write and drain"
    assert _cfg(env)["circuit_state"] == "open"
    assert _waiting() == 10, "the whole batch is held, never dropped"
    cfg = _cfg(env)
    cfg["circuit_retry_at"] = 0  # the half-open probe is due now
    env.redis.kv[KEY] = json.dumps(cfg)
    asyncio.run(siem._replay_held_events(MagicMock()))
    assert recv.wait(lambda: len(recv.connections) >= 2 and len(recv.connections[1]) >= 10)
    ids = [json.loads(_parse(f).group("msg"))["source"]["mongo_id"] for f in recv.connections[1]]
    assert ids == [f"q{i}" for i in range(1, 11)], "replayed in order, no duplicate inside the batch"
    assert _waiting() == 0
    assert env.net.datagram_endpoints == []


def test_spill_overflow_writes_a_gap_event(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """R5: events lost when the spill is full are reported by a gap event, never silently."""
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_MAX_BYTES", 4096)
    total = 80

    async def _go() -> tuple[list[dict[str, Any]], dict[str, Any]]:
        for i in range(total):
            await export_buffer.spill_export_event(_ev(i))
        drained: list[dict[str, Any]] = []
        while True:
            batch = await export_buffer.drain_spill_batch()
            if not batch:
                break
            drained.extend(batch)
        return drained, await export_buffer.export_buffer_stats()

    drained, stats = asyncio.run(_go())
    gaps = [e for e in drained if e.get("event_type") == "gap"]
    assert gaps, "spill overflow dropped events without a gap event"
    assert all(g["details"].get("reason") == "spill_overflow" for g in gaps)
    lost = sum(int(g["details"]["count"]) for g in gaps)
    kept = [e for e in drained if e.get("event_type") != "gap"]
    assert len(kept) + lost == total, "every event is either kept or counted in a gap"
    assert int(stats.get("dropped_total") or 0) >= lost
    # Stamped for the current destination, so replay sends the gap instead of dropping it.
    assert all(g.get(export_buffer.DEST_EPOCH_KEY) == 0 for g in gaps)


def test_spill_overflow_gap_fits_inside_the_spill_cap(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """R5 gap and the spill cap together: the gap line written at the front counts against
    SIEM_EXPORT_SPILL_MAX_BYTES (test_export_buffer_streaming::test_truncate_keeps_newest_portion),
    after every append, while every event is still kept or counted."""
    cap = 1024
    monkeypatch.setattr(export_buffer.config, "SIEM_EXPORT_SPILL_MAX_BYTES", cap)
    spill = Path(export_buffer.config.SIEM_EXPORT_SPILL_PATH)
    total = 120

    async def _go() -> list[dict[str, Any]]:
        for i in range(total):
            assert await export_buffer.spill_export_event(_ev(i)) is True
            assert spill.stat().st_size <= cap, (i, spill.stat().st_size)
        drained: list[dict[str, Any]] = []
        while batch := await export_buffer.drain_spill_batch():
            drained.extend(batch)
        return drained

    drained = asyncio.run(_go())
    gaps = [e for e in drained if e.get("event_type") == "gap"]
    kept = [e for e in drained if e.get("event_type") != "gap"]
    assert gaps and len(kept) + sum(int(g["details"]["count"]) for g in gaps) == total
    assert kept and kept[-1]["url"] == _ev(total - 1)["url"], "the newest event is kept"


@pytest.mark.parametrize("how", ["raises", "returns_false"])
def test_spill_write_failure_is_counted_and_reported_by_a_gap(env, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    """R3 item 5: a spill that cannot be written (disk full, OSError) loses events honestly: the
    drop is counted and a gap event (reason spill_write_failed) is held off disk, then sent first."""
    real = export_buffer._append_line_sync

    def _broken(path, line, max_bytes):
        if how == "raises":
            raise OSError(28, "No space left on device")
        return False, 0

    monkeypatch.setattr(export_buffer, "_append_line_sync", _broken)

    async def _fail() -> list[bool]:
        return [await export_buffer.spill_export_event(_ev(i)) for i in range(3)]

    assert asyncio.run(_fail()) == [False, False, False], "a failed write is reported, never raised"
    stats = asyncio.run(export_buffer.export_buffer_stats())
    assert int(stats.get("dropped_total") or 0) == 3
    monkeypatch.setattr(export_buffer, "_append_line_sync", real)
    asyncio.run(export_buffer.spill_export_event(_ev(9)))
    drained = asyncio.run(export_buffer.drain_spill_batch())
    assert drained and drained[0].get("event_type") == "gap", drained
    gap = drained[0]
    assert gap["details"].get("reason") == "spill_write_failed"
    assert int(gap["details"]["count"]) == 3 and gap["details"].get("count_unknown") is False
    assert gap.get(export_buffer.DEST_EPOCH_KEY) == 0
    assert [e["source"]["mongo_id"] for e in drained[1:]] == ["q9"]
    assert asyncio.run(export_buffer.drain_spill_batch()) in ([], None), "the gap is sent once"


def test_tls_identity_change_bumps_epoch_and_old_events_never_reach_new(env, pki, receivers) -> None:
    recv_b = receivers(pki.wrong_ca)  # the new destination: same name and port, CA B
    env.net.target_port = recv_b.port
    _store(env, **_tls_cfg(pki.ca_a_pem))
    items = _queue([_ev(1), _ev(2), _ev(3)])
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_b_pem)})
    assert _cfg(env).get("destination_epoch") == 1, "a new CA is a new destination"
    asyncio.run(siem._flush_siem_batch(MagicMock(), items))
    time.sleep(0.2)
    assert recv_b.all_frames() == []
    assert env.net.datagram_endpoints == []
    assert _waiting() == 0, "dropped, not held for the new destination"


@pytest.mark.parametrize(
    "extra",
    [
        {"verify": False},
        {"tls_verify": False},
        {"verify_tls": "no"},
        {"syslog_verify_certificate": False},
        {"insecure": True},
        {"tls_insecure": True},
        {"skip_verify": True},
        {"insecure_skip_verify": True},
        {"syslog_tls_skip_verification": True},
        {"tls": {"verify": False}},
    ],
)
def test_skip_verification_in_any_form_is_422(env, pki, extra: dict) -> None:
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_a_pem), **extra}, expect=422)
    assert KEY not in env.redis.kv, "a refused body changes nothing"


@pytest.mark.parametrize(
    "url",
    [
        f"https://{NAME}/hook?verify=no",
        f"https://{NAME}/hook?token=abc&insecure=1",
        f"https://{NAME}/hook?tls_skip_verify=true",
        f"https://{NAME}/hook?sslVerify=false",
        f"https://{NAME}/hook?a=1&Insecure_Skip_Verify=yes",
    ],
)
def test_webhook_url_with_a_skip_verification_query_is_422(env, url: str) -> None:
    """Q7 (CTO): R3 forbids a skip switch as a URL parameter too; such a URL is refused, never stored."""
    _put(env, {"enabled": True, "destination_type": "webhook", "webhook_url": url}, expect=422)
    assert KEY not in env.redis.kv


# R3 item 7: the key check runs after percent-decoding (until stable) and NFKC + casefold, and a
# key that is not plain ASCII after that is refused. Same rule for the body, the PUT query and
# the webhook URL query.
@pytest.mark.parametrize(
    "extra",
    [
        {"VERIFY": False},
        {"\uff56\uff45\uff52\uff49\uff46\uff59": False},  # fullwidth "verify" (NFKC -> verify)
        {"s\u212aip": True},  # KELVIN SIGN (NFKC -> K, casefold -> k): "skip"
        {"v\u0435rify": False},  # Cyrillic e: a non-ASCII key is refused
        {"%76erify": False},  # percent-encoded key
        {"%2569nsecure": True},  # double-encoded "insecure"
        {"tls": {"\u0130nsecure": True}},  # nested, non-ASCII
        {"caf\u00e9": "x"},  # any non-ASCII key, even an innocent one
    ],
    ids=["upper", "fullwidth", "kelvin", "cyrillic", "pct", "pct2", "nested_nonascii", "nonascii"],
)
def test_skip_verification_keys_are_refused_after_decoding_and_folding(env, pki, extra: dict) -> None:
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_a_pem), **extra}, expect=422)
    assert KEY not in env.redis.kv


@pytest.mark.parametrize(
    "query",
    ["verify=false", "%69nsecure=1", "%2573kip_verify=1", "\uff56erify=0", "tls_v%C3%A9rify=0"],
    ids=["plain", "pct", "pct2", "fullwidth", "nonascii"],
)
def test_put_query_with_a_skip_verification_key_is_422(env, pki, query: str) -> None:
    with TestClient(app_main.app) as client:
        r = client.put(
            f"/admin/integrations/log-export?{query}",
            json={"enabled": True, **_tls_cfg(pki.ca_a_pem)},
            headers=env.auth,
        )
    assert r.status_code == 422, r.text
    assert KEY not in env.redis.kv


@pytest.mark.parametrize(
    "url",
    [
        f"https://{NAME}/hook?%76erify=0",
        f"https://{NAME}/hook?%2576erify=0",
        f"https://{NAME}/hook?Sk%49p=1",
        f"https://{NAME}/hook?\uff49nsecure=1",
        f"https://{NAME}/hook?v%C3%A9rify=0",
        f"https://{NAME}/hook?a=1&%E2%84%AAey=1",  # decodes to KELVIN SIGN + "ey": not ASCII
    ],
    ids=["pct", "pct2", "mixed_case_pct", "fullwidth", "nonascii_pct", "kelvin_pct"],
)
def test_webhook_url_query_keys_are_checked_after_decoding_and_folding(env, url: str) -> None:
    _put(env, {"enabled": True, "destination_type": "webhook", "webhook_url": url}, expect=422)
    assert KEY not in env.redis.kv


def test_siem_tls_module_has_no_unverified_path() -> None:
    src = (ROOT / "sidecar/app/integrations/siem_tls.py").read_text(encoding="utf-8")
    for forbidden in ("CERT_NONE", "_create_unverified_context", "check_hostname = False", "check_hostname=False"):
        assert forbidden not in src, forbidden


# ---------- privacy filter (R4) ----------

PEOPLE = ("zubair", "yasmine", "karim")


def _people_events() -> list[dict[str, Any]]:
    return [
        _ev(
            1,
            url="https://evil.example/secret/path?token=abc123",
            user_id="zubair@corp.example",
            details={"client_ip": "10.1.2.3"},
            source={"collection": "requests", "mongo_id": "p1"},
        ),
        _ev(
            2,
            event_type="investigation_case",
            verdict="open",
            url="evil.example",
            user_id="CORP\\yasmine",
            details={"case_id": "c1", "person": "CORP\\yasmine", "hosts": ["evil.example"], "hostname": "WIN11-07"},
            source={"collection": "investigation_cases", "mongo_id": "p2"},
        ),
        _ev(
            3,
            event_type="dlp_case",
            verdict="new",
            url=None,
            user_id="karim@corp.example",
            admin_user="karim@corp.example",
            details={"correlation_id": "corr-1", "assignee": "karim@corp.example", "case_status": "new"},
            source={"collection": "dlp_cases", "mongo_id": "p3"},
        ),
    ]


def _syslog_body(fmt: str, **privacy) -> dict[str, Any]:
    return {
        "enabled": True,
        "destination_type": "syslog",
        "syslog_transport": "udp",
        "syslog_host": NAME,
        "syslog_port": 514,
        "format": fmt,
        "privacy_user_code": False,
        "privacy_no_url_path": False,
        "privacy_blocks_only": False,
        **privacy,
    }


@pytest.fixture
def captured(env, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    lines: list[str] = []

    async def _syslog(batch, **_kw):
        lines.extend(str(x) for x in batch)
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    return lines


@pytest.mark.parametrize("fmt", ["json", "cef", "leef"])
def test_privacy_user_code_hides_names_in_every_format(env, captured, fmt: str) -> None:
    _put(env, _syslog_body(fmt, privacy_user_code=True))
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue(_people_events())))
    assert len(captured) == 3
    for line in captured:
        for person in PEOPLE:
            assert person not in line.lower(), (person, line)
        assert "corp.example" not in line.lower()
    if fmt == "json":
        assert all(json.loads(line)["user_id"].startswith("usr_") for line in captured)


@pytest.mark.parametrize("fmt", ["json", "cef", "leef"])
def test_privacy_no_url_path_in_every_format(env, captured, fmt: str) -> None:
    _put(env, _syslog_body(fmt, privacy_no_url_path=True))
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue(_people_events()[:1])))
    assert len(captured) == 1
    line = captured[0]
    assert "/secret/path" not in line and "token=abc123" not in line and "?token" not in line
    assert "evil.example" in line, "the host stays"


def test_privacy_blocks_only_drops_allow_events(env, captured) -> None:
    _put(env, _syslog_body("json", privacy_blocks_only=True))
    allow = _ev(
        5,
        event_type="dlp",
        verdict="allow",
        details={"channel": "web", "triggered_rule": "card"},
        source={"collection": "dlp_events", "mongo_id": "a5"},
    )
    gap = siem.siem_event_gap(label="requests(block)")
    # Q5 (CTO): with "blocks and incidents only", notification is kept, admin_action is dropped.
    note = _ev(
        6,
        event_type="notification",
        verdict="open",
        url=None,
        user_id="system",
        details={"severity": "warning", "name": "siem.oplog_gap", "state": "open"},
        source={"collection": "notifications_inbox", "mongo_id": "n6"},
    )
    admin = _ev(
        7,
        event_type="admin_action",
        verdict=None,
        url=None,
        user_id="karim@corp.example",
        admin_user="karim@corp.example",
        details={"action": "policy_change", "target": "karim@corp.example"},
        source={"collection": "admin_audit", "mongo_id": "a7"},
    )
    checkpoint = _ev(
        8,
        event_type="audit_checkpoint",
        verdict=None,
        url=None,
        user_id="system",
        details={"seq_to": 8, "signature_b64": "c2ln"},
        source={"collection": "admin_audit_checkpoints", "mongo_id": "8"},
    )
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([_ev(4), allow, gap, note, admin, checkpoint])))
    sent = [json.loads(line) for line in captured]
    types = [e["event_type"] for e in sent]
    assert "block" in types, "blocks are sent"
    assert "gap" in types, "a gap event is never filtered (R5)"
    assert "audit_checkpoint" in types, "the integrity anchor is never filtered"
    assert "notification" in types, "Q5: appliance problems are kept"
    assert "admin_action" not in types, "Q5: admin actions are always dropped under blocks only"
    assert not [e for e in sent if e["event_type"] == "dlp" and e.get("verdict") == "allow"]


def test_admin_actions_are_exported_when_blocks_only_is_off(env, captured) -> None:
    """Q5 both ways (CTO correction to R3): dropped only with privacy_blocks_only ON (pinned above),
    exported otherwise. Passes before the code by design: base exports every admin action."""
    _put(env, _syslog_body("json"))
    admin = _ev(
        10,
        event_type="admin_action",
        verdict=None,
        url=None,
        user_id="karim@corp.example",
        admin_user="karim@corp.example",
        details={"action": "policy_change", "target": "blocklist"},
        source={"collection": "admin_audit", "mongo_id": "a10"},
    )
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([admin])))
    sent = [json.loads(line) for line in captured]
    assert [e["event_type"] for e in sent] == ["admin_action"]
    assert sent[0]["details"] == {"action": "policy_change", "target": "blocklist"}


# R3 item 3: free text that can carry names, URL paths or tokens.
SECRET_TEXT = "mail zubair@corp.example about https://evil.example/secret/path?token=abc123"
EVIDENCE = "s3://dlp-evidence/zubair/2026-12-22/payroll.xlsx"


def _free_text_events() -> list[dict[str, Any]]:
    return [
        _ev(11, details={"page_text_excerpt": SECRET_TEXT}, source={"collection": "requests", "mongo_id": "f11"}),
        _ev(
            12,
            event_type="dlp",
            verdict="block",
            url="evil.example",
            details={"channel": "web", "evidence_uri": EVIDENCE, "scan_path": "tap_stream"},
            source={"collection": "dlp_events", "mongo_id": "f12"},
        ),
    ]


@pytest.mark.parametrize("fmt", ["json", "cef", "leef"])
@pytest.mark.parametrize(
    "privacy",
    [{"privacy_user_code": True}, {"privacy_no_url_path": True}, {"privacy_user_code": True, "privacy_no_url_path": True}],
    ids=["user_code", "no_url_path", "both"],
)
def test_privacy_drops_page_text_and_evidence_links(env, captured, fmt: str, privacy: dict) -> None:
    """JSON fails before the code. CEF and LEEF carry no ``details`` today (fixed extension list in
    siem_format.py), so for them this is a guard that passes before by design: a later CEF/LEEF
    extension must not start carrying the excerpt or the evidence link."""
    _put(env, _syslog_body(fmt, **privacy))
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue(_free_text_events())))
    assert len(captured) == 2, captured
    for line in captured:
        low = line.lower()
        assert "zubair" not in low and "token=abc123" not in low and "/secret/path" not in low, line
        assert "dlp-evidence" not in low and "payroll" not in low, line
        assert "page_text_excerpt" not in line and "evidence_uri" not in line, line
    if fmt == "json":
        assert all(json.loads(x)["details"].get("scan_path") in (None, "tap_stream") for x in captured)
        assert "tap_stream" in " ".join(captured), "scan_path is a fixed value (tap_stream/tap/endpoint), kept"


def test_page_text_and_evidence_links_are_sent_only_with_both_off(env, captured) -> None:
    """JSON only: CEF and LEEF have no field for either (see above)."""
    _put(env, _syslog_body("json"))
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue(_free_text_events())))
    text = " ".join(captured)
    assert "zubair@corp.example" in text and EVIDENCE in text, "privacy all OFF sends what the box holds"


FILE_NAME = "payroll-zubair-2026.xlsx"


def _filename_event() -> dict[str, Any]:
    return _ev(
        13,
        event_type="dlp",
        verdict="block",
        url="files.example",
        details={
            "channel": "endpoint",
            "filename_meta": {"name": FILE_NAME, "ext": "xlsx", "size": 48213},
            "file_hash": "ab" * 32,
            "scan_path": "endpoint",
        },
        source={"collection": "dlp_events", "mongo_id": "f13"},
    )


@pytest.mark.parametrize(
    "privacy,dropped",
    [
        ({"privacy_user_code": True}, True),
        ({"privacy_no_url_path": True}, True),
        ({"privacy_user_code": True, "privacy_no_url_path": True}, True),
        ({}, False),
    ],
    ids=["user_code", "no_url_path", "both", "both_off"],
)
def test_privacy_drops_the_file_name(env, captured, privacy: dict, dropped: bool) -> None:
    """R4 item 6 (review A P3): ``details.filename_meta`` holds the file name, often a person's
    name. It follows page_text_excerpt and evidence_uri (§4, §13.3). JSON only: CEF and LEEF carry no
    ``details``. The ``both_off`` case passes before by design (base sends everything)."""
    _put(env, _syslog_body("json", **privacy))
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([_filename_event()])))
    assert len(captured) == 1, captured
    details = json.loads(captured[0])["details"]
    if dropped:
        assert "filename_meta" not in details, details
        assert "payroll" not in captured[0].lower() and "zubair" not in captured[0].lower(), captured[0]
        assert details.get("file_hash") == "ab" * 32, "the hash is not a name: it stays"
    else:
        assert (details.get("filename_meta") or {}).get("name") == FILE_NAME, details


def test_privacy_reduces_admin_action_details_to_the_action(env, captured) -> None:
    """Review A: with blocks only OFF, an admin action can still carry names in free details."""
    _put(env, _syslog_body("json", privacy_user_code=True, privacy_no_url_path=True))
    admin = _ev(
        9,
        event_type="admin_action",
        verdict=None,
        url="https://evil.example/secret/path?token=abc123",
        user_id="karim@corp.example",
        admin_user="karim@corp.example",
        details={"action": "user_role_set", "target_user": "zubair@corp.example", "note": "for zubair"},
        source={"collection": "admin_audit", "mongo_id": "a9"},
    )
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([admin])))
    assert len(captured) == 1
    sent = json.loads(captured[0])
    assert sent["details"] == {"action": "user_role_set"}, sent["details"]
    assert sent["admin_user"].startswith("usr_") and "zubair" not in captured[0].lower()
    assert "/secret/path" not in captured[0]


def test_privacy_codes_differ_between_destinations(env, captured) -> None:
    _put(env, _syslog_body("json", privacy_user_code=True))
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue(_people_events()[:1])))
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue(_people_events()[:1])))
    _put(env, _syslog_body("json", privacy_user_code=True, syslog_port=1514))  # a new destination
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue(_people_events()[:1])))
    codes = [json.loads(line)["user_id"] for line in captured]
    assert len(codes) == 3
    assert codes[0].startswith("usr_")
    assert codes[0] == codes[1], "stable for one destination"
    assert codes[2] != codes[0], "unlinkable across destinations"


class _Resp:
    status_code = 200


class _FakeHttp:
    def __init__(self) -> None:
        self.posts: list[tuple[str, Any]] = []

    async def post(self, url, json=None, content=None, headers=None, timeout=None, extensions=None):  # noqa: A002
        self.posts.append((url, json if json is not None else content))
        return _Resp()


def test_privacy_applies_to_webhook(env) -> None:
    _put(
        env,
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": f"https://{NAME}/hook",
            "privacy_user_code": True,
            "privacy_no_url_path": True,
        },
    )
    client = _FakeHttp()
    asyncio.run(siem._flush_siem_batch(client, _queue(_people_events()[:1])))
    assert len(client.posts) == 1
    body = client.posts[0][1]
    text = json.dumps(body).lower()
    assert "zubair" not in text and "/secret/path" not in text
    assert body["user_id"].startswith("usr_")


# ---------- UDP, key at rest, audit ----------


def test_udp_still_sends_and_is_labelled_may_lose_events(env, pki) -> None:
    _put(env, _syslog_body("json"))
    got = _get(env)
    assert got.get("syslog_transport") == "udp"
    assert got.get("may_lose_events") is True
    for key in got:
        assert not re.search(r"verify|insecure|skip", key, re.I), key
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([_ev(1)])))
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)]
    assert len(env.net.datagrams) == 1
    _put(env, {"enabled": True, **_tls_cfg(pki.ca_a_pem)})
    assert _get(env).get("may_lose_events") is False


# ---------- R4 item 1 (review B P1): upgrade from r1.1.0 ----------

# What r1.1.0 (6c46734a) stores after an admin saved a syslog destination: _DEFAULT merged with
# LogExportBody and the circuit fields. No syslog_transport, no privacy switch. Frozen here, so the
# test does not depend on the new _DEFAULT.
R110_HONESTY = "Sends to your SIEM — does not replace SIEM. Off-box CEF/LEEF/JSON only; not WORM/HSM storage."
R110_SYSLOG = {
    "enabled": True,
    "destination_type": "syslog",
    "webhook_url": "",
    "syslog_host": NAME,
    "syslog_port": 514,
    "format": "json",
    "include_investigation_cases": True,
    "include_notifications": True,
    "batch_size": 100,
    "batch_interval_sec": 5,
    "circuit_state": "closed",
    "last_error": "",
    "buffer_pct": 0,
    "honesty": R110_HONESTY,
    "circuit_opened_at": None,
    "circuit_retry_at": None,
    "circuit_probe_failures": 0,
    "destination_epoch": 1,
}
PRIVACY_KEYS = ("privacy_user_code", "privacy_no_url_path", "privacy_blocks_only")


def _seed_r110(env, **over) -> None:
    env.redis.kv[KEY] = json.dumps({**R110_SYSLOG, **over})


def test_an_r1_1_0_syslog_destination_stays_udp_after_the_upgrade(env) -> None:
    """Q1: a stored row without syslog_transport was UDP and stays UDP, labelled, never flipped to
    TLS by a default (the GET merge is {**_DEFAULT, **stored}, log_export.py:46)."""
    from sidecar.app.integrations import log_export

    assert log_export._DEFAULT.get("syslog_transport") in (None, "udp"), (
        "_DEFAULT is merged under every stored row: it must never say tls"
    )
    _seed_r110(env)
    got = _get(env)
    assert got.get("syslog_transport") == "udp", got.get("syslog_transport")
    assert got.get("may_lose_events") is True
    asyncio.run(siem._flush_siem_batch(MagicMock(), _queue([_ev(1)])))
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)], "still sent by UDP"
    assert env.net.connects == [], "no TLS attempt for an upgraded UDP row"


def test_an_r1_1_0_destination_shows_the_privacy_banner_with_the_switches_off(env) -> None:
    """Q4: upgraded rows keep all three switches OFF (SOC correlation unchanged) and say so."""
    _seed_r110(env)
    got = _get(env)
    assert [got.get(k) for k in PRIVACY_KEYS] == [False, False, False], got
    assert got.get("privacy_upgrade_notice") is True, got


def test_saving_an_upgraded_destination_without_transport_or_privacy_keeps_them(env) -> None:
    """A save that omits the new fields (an older script, or a change of format only) is not a new
    destination: UDP stays and is now written down; the switches stay OFF; the banner stays."""
    _seed_r110(env)
    _put(
        env,
        {"enabled": True, "destination_type": "syslog", "syslog_host": NAME, "syslog_port": 514, "format": "cef"},
    )
    stored = _cfg(env)
    assert stored.get("syslog_transport") == "udp", stored.get("syslog_transport")
    got = _get(env)
    assert got.get("syslog_transport") == "udp" and got.get("may_lose_events") is True
    assert [got.get(k) for k in PRIVACY_KEYS] == [False, False, False]
    assert got.get("privacy_upgrade_notice") is True, "only an explicit choice of the switches clears it"


def test_the_privacy_banner_clears_once_the_admin_saves_the_switches(env) -> None:
    _seed_r110(env)
    _put(env, _syslog_body("json"))  # the three switches sent explicitly (all OFF is a choice)
    got = _get(env)
    assert got.get("privacy_upgrade_notice") is False, got


def test_a_new_syslog_destination_gets_tls_and_privacy_on(env, pki) -> None:
    """Q1/Q4: only a destination created now gets the new defaults (no stored destination before)."""
    assert KEY not in env.redis.kv
    _put(
        env,
        {
            "enabled": True,
            "destination_type": "syslog",
            "syslog_host": NAME,
            "syslog_port": TLS_PORT,
            "syslog_ca_pem": pki.ca_a_pem,
            "format": "json",
        },
    )
    got = _get(env)
    assert got.get("syslog_transport") == "tls", got.get("syslog_transport")
    assert got.get("may_lose_events") is False
    assert [got.get(k) for k in PRIVACY_KEYS] == [True, True, False], got
    assert got.get("privacy_upgrade_notice") is False


def test_an_r1_1_0_webhook_is_kept_and_encrypted_at_the_next_save(env) -> None:
    url = f"https://{NAME}/legacy-r110?token=r110-w9"
    _seed_r110(env, destination_type="webhook", webhook_url=url, syslog_host="")
    got = _get(env)
    assert got.get("webhook_url_set") is True and "r110-w9" not in json.dumps(got)
    assert got.get("privacy_upgrade_notice") is True
    client = _FakeHttp()
    asyncio.run(siem._flush_siem_batch(client, _queue([_ev(1)])))
    assert client.posts and _same_target(client.posts[0][0], url), "the clear legacy URL still works"
    _put(env, {"enabled": True, "destination_type": "webhook", "format": "json"})
    raw = env.redis.kv[KEY]
    assert "r110-w9" not in raw and json.loads(raw)["webhook_url"].startswith("enc:v1:")
    assert [json.loads(raw).get(k) for k in PRIVACY_KEYS] == [False, False, False], "a save keeps the upgrade choice"


@pytest.mark.parametrize("how", ["r110_host_kept", "stored_udp_host_cleared"])
def test_the_last_syslog_transport_survives_a_none_interlude(env, how: str) -> None:
    """R4b item 6 (review A P3): turning the destination off (``none``) and back to syslog
    without a transport is not a new destination. The stored transport wins; an r1.1.0 row with a
    syslog host and no transport is udp. Only a row that never had a syslog destination gets tls."""
    if how == "r110_host_kept":
        _seed_r110(env)
        off = {"enabled": False, "destination_type": "none", "syslog_host": NAME, "syslog_port": 514, "format": "json"}
    else:
        _store(env, **_syslog_body("json"))  # written by the new code: syslog_transport "udp" stored
        off = {"enabled": False, "destination_type": "none"}  # the form clears the host
    _put(env, off)
    assert _cfg(env).get("syslog_transport") == "udp", "the off save keeps (or writes) the last transport"
    _put(env, {"enabled": True, "destination_type": "syslog", "syslog_host": NAME, "syslog_port": 514, "format": "json"})
    got = _get(env)
    assert got.get("syslog_transport") == "udp", got.get("syslog_transport")
    assert got.get("may_lose_events") is True


def test_an_r1_1_0_webhook_switched_to_syslog_gets_tls_and_keeps_the_privacy_choice(env, pki) -> None:
    """R4b item 6 (review B P3): §14.1 row 3. No syslog transport ever existed, so tls; the
    switches were never chosen, so they are written OFF and the banner stays."""
    _seed_r110(env, destination_type="webhook", webhook_url=f"https://{NAME}/legacy-r110", syslog_host="")
    _put(
        env,
        {
            "enabled": True,
            "destination_type": "syslog",
            "syslog_host": NAME,
            "syslog_port": TLS_PORT,
            "syslog_ca_pem": pki.ca_a_pem,
            "format": "json",
        },
    )
    got = _get(env)
    assert got.get("syslog_transport") == "tls", got.get("syslog_transport")
    assert got.get("may_lose_events") is False
    assert [got.get(k) for k in PRIVACY_KEYS] == [False, False, False], got
    assert got.get("privacy_upgrade_notice") is True, got


def test_client_key_encrypted_at_rest_and_never_returned(env, pki) -> None:
    key_body = pki.client.key_pem.strip().splitlines()[1]
    r = _put(
        env,
        {
            "enabled": True,
            **_tls_cfg(pki.ca_a_pem),
            "syslog_client_cert_pem": pki.client.cert_pem,
            "syslog_client_key_pem": pki.client.key_pem,
        },
    )
    raw = env.redis.kv[KEY]
    assert "PRIVATE KEY" not in raw and key_body not in raw, "the stored client key is not the PEM"
    assert "enc:v1:" in raw, "the client key is stored encrypted"
    got = _get(env)
    for text in (r.text, json.dumps(got)):
        assert "PRIVATE KEY" not in text and key_body not in text
    assert got.get("syslog_client_key_set") is True
    assert _same_fp(got.get("syslog_ca_fingerprint_sha256"), pki.ca_a)
    assert _same_fp(got.get("syslog_client_cert_fingerprint_sha256"), pki.client.cert)
    assert "BEGIN CERTIFICATE" not in json.dumps(got), "GET shows fingerprints, not PEMs"


def _siem_rows(env) -> list[dict[str, Any]]:
    return [row for row in env.audit.rows if "siem_destination_set" in json.dumps(row, default=str)]


def test_tls_save_audit_records_fingerprints_not_pems(env, pki) -> None:
    key_body = pki.client.key_pem.strip().splitlines()[1]
    _put(
        env,
        {
            "enabled": True,
            **_tls_cfg(pki.ca_a_pem),
            "syslog_client_cert_pem": pki.client.cert_pem,
            "syslog_client_key_pem": pki.client.key_pem,
            "privacy_user_code": True,
        },
    )
    rows = _siem_rows(env)
    assert rows, "the save is in the signed trail"
    text = json.dumps(rows, default=str)
    assert "BEGIN" not in text and key_body not in text
    assert '"syslog_transport": "tls"' in text
    assert _fp(pki.ca_a) in text.replace(":", "").lower()
    assert _fp(pki.client.cert) in text.replace(":", "").lower()
    assert '"privacy_user_code": true' in text


def test_save_while_trail_down_changes_nothing(env, pki, monkeypatch: pytest.MonkeyPatch) -> None:
    """R2 guard: the trail is down, so the TLS destination, CA and key are not saved."""
    from sidecar.app import admin_audit_chain

    async def _down(*_a, **_k):
        raise RuntimeError("trail down")

    monkeypatch.setattr(admin_audit_chain, "record_admin_change", _down)
    _put(
        env,
        {
            "enabled": True,
            **_tls_cfg(pki.ca_a_pem),
            "syslog_client_cert_pem": pki.client.cert_pem,
            "syslog_client_key_pem": pki.client.key_pem,
        },
        expect=503,
    )
    assert KEY not in env.redis.kv


# ---------- one sender ----------


def test_one_sender_for_forwarding_replay_and_test(env, pki, monkeypatch: pytest.MonkeyPatch) -> None:
    """Forwarding, replay and the exporter's Test worker all go through siem.send_syslog_lines with
    TLS. The sidecar's Test route never sends: it hands the request to the exporter through Redis
    (R3 item 6, design §12.3)."""
    calls: list[dict[str, Any]] = []

    async def _syslog(lines, **kw):
        calls.append({"lines": list(lines), **kw})
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    monkeypatch.setenv("SIEM_EXPORTER_TEST_TIMEOUT_SEC", "0.3")
    _store(env, **_tls_cfg(pki.ca_a_pem))
    asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)]))
    asyncio.run(export_buffer.spill_export_event(_ev(2)))
    asyncio.run(siem._replay_held_events(MagicMock()))
    assert len(calls) == 2, calls
    with TestClient(app_main.app) as client:
        r = client.post("/admin/integrations/log-export/test", headers=env.auth)
    assert r.status_code == 200, r.text
    assert len(calls) == 2, "the sidecar route never sends"
    assert env.redis.lists.get("swg:siem:test:req"), "the route hands the Test to the exporter"
    add_rpop(env.redis)
    monkeypatch.setenv("SWG_SIEM_EXPORTER", "1")
    asyncio.run(siem.siem_test_worker_once())
    assert len(calls) == 3, calls
    assert all(c.get("host") == NAME for c in calls)
    assert all(c.get("tls") is not None for c in calls), "every caller asks for TLS"
    assert env.net.datagram_endpoints == []


def add_rpop(redis) -> None:
    """Test harness: the shared FakeRedis has LPUSH but no RPOP; the Test worker pops with RPOP."""
    if hasattr(redis, "rpop"):
        return

    async def rpop(key: str):
        lst = redis.lists.get(key) or []
        return lst.pop() if lst else None

    redis.rpop = rpop

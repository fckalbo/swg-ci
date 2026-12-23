"""ME-1/ME-2: mail engine settings (encrypted, write-only password) and outbound sender."""

from __future__ import annotations

import asyncio
import smtplib
import socket
import threading

import pytest

from sidecar.app.mail_engine import outbound
from sidecar.app.mail_engine import settings as ms


@pytest.fixture(autouse=True)
def _key(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "k" / "settings.key"))
    monkeypatch.setattr(outbound, "_backoff", _no_sleep)


async def _no_sleep(_s):
    return None


class _FakeColl:
    """Just enough of a Motor collection for the delivery log (unique idempotency_key)."""

    def __init__(self):
        self.rows: dict[str, dict] = {}

    async def insert_one(self, row):
        from pymongo.errors import DuplicateKeyError

        k = row.get("idempotency_key")
        if k and any(r.get("idempotency_key") == k for r in self.rows.values()):
            raise DuplicateKeyError("dup")
        self.rows[row["_id"]] = dict(row)

    async def find_one(self, q, *_a):
        for r in self.rows.values():
            if all(r.get(k) == v for k, v in q.items()):
                return dict(r)
        return None

    async def update_one(self, q, upd):
        self.rows[q["_id"]].update(upd["$set"])


def test_password_encrypted_and_never_in_public_view(tmp_path):
    tok = ms.encrypt("s3cret")
    assert tok and "s3cret" not in tok
    assert ms.decrypt(tok) == "s3cret"
    view = ms.public_view({"host": "smtp.x", "from_addr": "a@x", "password": "s3cret"})
    assert "password" not in view and view["password_set"] is True and view["configured"] is True
    assert (tmp_path / "k" / "settings.key").stat().st_mode & 0o777 == 0o600


def test_wrong_key_does_not_leak_or_crash(tmp_path, monkeypatch):
    tok = ms.encrypt("s3cret")
    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "other.key"))
    assert ms.decrypt(tok) == ""


@pytest.mark.parametrize("body", [
    {"host": "a b"}, {"host": "x", "port": 0}, {"host": "x", "port": "abc"},
    {"security": "plain"}, {"from_addr": "nobody"}, {"from_addr": "a@b.c\r\nBcc: evil@x"},
])
def test_validate_rejects(body):
    with pytest.raises(ValueError):
        ms.validate(body)


def _settings(port=25, **kw):
    s = {"host": "127.0.0.1", "port": port, "security": "none", "username": "", "password": "", "from_addr": "swg@lab.test"}
    s.update(kw)

    async def _load():
        return s

    return _load


def test_not_configured_is_logged_failed(monkeypatch):
    monkeypatch.setattr(ms, "load", _settings(host=""))
    out = asyncio.run(outbound.send(to=["a@b.c"], subject="s", text="t"))
    assert out["status"] == "failed" and out["reason"] == "not_configured"


def test_header_injection_recipient_dropped(monkeypatch):
    monkeypatch.setattr(ms, "load", _settings())
    out = asyncio.run(outbound.send(to=["a@b.c\r\nBcc: x@y"], subject="s", text="t"))
    assert out["reason"] == "no_valid_recipient"


def test_auth_failure_not_retried(monkeypatch):
    calls = []

    def boom(_s, _m):
        calls.append(1)
        raise smtplib.SMTPAuthenticationError(535, b"bad")

    monkeypatch.setattr(ms, "load", _settings())
    monkeypatch.setattr(outbound, "_submit", boom)
    out = asyncio.run(outbound.send(to=["a@b.c"], subject="s", text="t"))
    assert out["reason"] == "auth_failed" and len(calls) == 1


def test_unreachable_retried_three_times(monkeypatch):
    calls = []

    def boom(_s, _m):
        calls.append(1)
        raise ConnectionRefusedError()

    monkeypatch.setattr(ms, "load", _settings())
    monkeypatch.setattr(outbound, "_submit", boom)
    out = asyncio.run(outbound.send(to=["a@b.c"], subject="s", text="t"))
    assert out["reason"] == "unreachable" and len(calls) == outbound.RETRIES


def test_idempotency_key_sends_once(monkeypatch):
    coll, sent = _FakeColl(), []
    monkeypatch.setattr(outbound, "_coll", lambda: coll)
    monkeypatch.setattr(ms, "load", _settings())
    monkeypatch.setattr(outbound, "_submit", lambda _s, m: sent.append(m))
    first = asyncio.run(outbound.send(to=["a@b.c"], subject="s", text="t", idempotency_key="k1"))
    again = asyncio.run(outbound.send(to=["a@b.c"], subject="s", text="t", idempotency_key="k1"))
    assert first["status"] == "sent" and again.get("duplicate") is True and len(sent) == 1


def _mini_smtp():
    """Tiny SMTP receiver: records MAIL FROM / RCPT TO / DATA of one session."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got: dict = {"rcpt": []}

    def run():
        conn, _ = srv.accept()
        f = conn.makefile("rwb")

        def say(line):
            f.write(line.encode() + b"\r\n")
            f.flush()

        say("220 mini")
        while True:
            line = f.readline().decode().rstrip("\r\n")
            cmd = line.upper()
            if cmd.startswith(("EHLO", "HELO")):
                say("250 mini")
            elif cmd.startswith("MAIL FROM"):
                got["from"] = line
                say("250 ok")
            elif cmd.startswith("RCPT TO"):
                got["rcpt"].append(line)
                say("250 ok")
            elif cmd == "DATA":
                say("354 go")
                body = []
                while (ln := f.readline()) not in (b".\r\n", b""):
                    body.append(ln)
                got["data"] = b"".join(body).decode()
                say("250 queued")
            elif cmd == "QUIT":
                say("221 bye")
                break
            else:
                say("250 ok")
        conn.close()
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], got


def test_real_smtp_conversation(monkeypatch):
    port, got = _mini_smtp()
    # W9-5 (CTO Q13) fixture: loopback relays are refused, so the relay is a name answering a private
    # address (allowed); only the checked dial is then carried to the local server.
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *_a, **_k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.0.25", int(p)))] if h == "relay.lab.test" else [])
    real_connect = socket.socket.connect
    monkeypatch.setattr(socket.socket, "connect", lambda self, sa: real_connect(
        self, ("127.0.0.1", sa[1]) if tuple(sa) == ("10.20.0.25", port) else sa))
    monkeypatch.setattr(ms, "load", _settings(port=port, host="relay.lab.test"))
    out = asyncio.run(outbound.send(to=["it@customer.test"], subject="[Amastan · System] Disk almost full", text="hello"))
    assert out["status"] == "sent", out
    assert "it@customer.test" in got["rcpt"][0] and "swg@lab.test" in got["from"]
    assert "Disk almost full" in got["data"] and "X-Amastan-Kind: notification" in got["data"]


def test_image_contains_mail_engine_entrypoint():
    """The sidecar image copies entry modules one by one; compose runs `uvicorn mail_engine_main:app`."""
    from pathlib import Path

    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text()
    assert "COPY sidecar/mail_engine_main.py ." in dockerfile


def test_chat_channel_urls_are_masked_and_validated():
    pytest.importorskip("apprise")
    from sidecar.app.mail_engine import chat

    assert chat.mask("slack://T1234567890ABC/B2/C3") == "slack://T1234567890A…/••••"
    assert "secret" not in chat.mask("json://hooks.example.test/secret-token")
    assert chat.validate(["slack://T1/B2/C3"]) == ["slack://T1/B2/C3"]
    with pytest.raises(ValueError):
        chat.validate(["not a url"])


def test_snmp_trap_reaches_a_udp_receiver(monkeypatch):
    """A real v2c trap leaves pysnmp and arrives at a UDP listener with our community + title."""
    pytest.importorskip("pysnmp")
    from sidecar.app.mail_engine import snmp

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(5)
    port = sock.getsockname()[1]

    async def load():
        return {"host": "127.0.0.1", "port": port, "enabled": True, "community": "lab-community"}

    monkeypatch.setattr(snmp, "load", load)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    out = asyncio.run(snmp.trap(title="Disk almost full", key="HostDiskSpaceCritical"))
    data, _ = sock.recvfrom(65535)
    sock.close()
    assert out["status"] == "sent"
    assert b"lab-community" in data and b"Disk almost full" in data and b"HostDiskSpaceCritical" in data


def test_snmp_off_until_configured(monkeypatch):
    pytest.importorskip("pysnmp")
    from sidecar.app.mail_engine import snmp

    async def load():
        return {"host": "", "port": 162, "enabled": False, "community": ""}

    monkeypatch.setattr(snmp, "load", load)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    assert asyncio.run(snmp.trap(title="x"))["reason"] == "not_configured"
    with pytest.raises(ValueError):
        snmp.validate({"host": "bad host/x", "port": 162})

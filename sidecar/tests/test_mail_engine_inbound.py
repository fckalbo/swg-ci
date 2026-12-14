"""ME-4: inbound (aiosmtpd journal listener + ingester pipeline in the engine) and report mail via engine."""

from __future__ import annotations

import asyncio
import ipaddress
import smtplib
from pathlib import Path
from types import SimpleNamespace

import pytest

from sidecar.app.mail_engine import inbound, outbound

ROOT = Path(__file__).resolve().parents[2]


def _peer(ip):
    return SimpleNamespace(peer=(ip, 12345))


def test_handler_refuses_sources_outside_allowlist(tmp_path):
    h = inbound.JournalHandler(tmp_path, [ipaddress.ip_network("10.0.0.0/8")])
    env = SimpleNamespace(mail_from=None, mail_options=[], original_content=b"x", content=b"x")
    out = asyncio.run(h.handle_MAIL(None, _peer("203.0.113.9"), env, "a@b.c", []))
    assert out.startswith("550")
    assert asyncio.run(h.handle_DATA(None, _peer("203.0.113.9"), env)).startswith("550")
    assert not list(tmp_path.iterdir())


def test_handler_writes_complete_eml_atomically(tmp_path):
    h = inbound.JournalHandler(tmp_path, [ipaddress.ip_network("10.0.0.0/8")])
    raw = b"Subject: hi\r\n\r\nhttp://example.test/x\r\n"
    env = SimpleNamespace(mail_from=None, mail_options=[], original_content=raw, content=raw)
    assert asyncio.run(h.handle_DATA(None, _peer("10.1.2.3"), env)).startswith("250")
    files = list(tmp_path.iterdir())
    assert len(files) == 1 and files[0].suffix == ".eml" and files[0].read_bytes() == raw


def test_real_smtp_session_through_aiosmtpd(tmp_path, monkeypatch):
    """A real smtplib client talks to the aiosmtpd listener; the journal copy lands in the folder."""
    pytest.importorskip("aiosmtpd")
    from aiosmtpd.smtp import SMTP

    async def scenario():
        handler = inbound.JournalHandler(tmp_path, [ipaddress.ip_network("127.0.0.0/8")])
        server = await asyncio.get_running_loop().create_server(
            lambda: SMTP(handler, data_size_limit=10_000, hostname="t"), host="127.0.0.1", port=0
        )
        port = server.sockets[0].getsockname()[1]

        def client():
            with smtplib.SMTP("127.0.0.1", port, timeout=10) as c:
                c.sendmail("exchange@customer.test", ["journal@amastan.test"], b"Subject: s\r\n\r\nbody http://a.test\r\n")
                with pytest.raises(smtplib.SMTPException):  # over the size limit
                    c.sendmail("exchange@customer.test", ["journal@amastan.test"], b"Subject: big\r\n\r\n" + b"x" * 20_000)

        await asyncio.to_thread(client)
        server.close()

    asyncio.run(scenario())
    files = list(tmp_path.glob("*.eml"))
    assert len(files) == 1 and b"http://a.test" in files[0].read_bytes()


def test_inbound_off_by_default(monkeypatch):
    monkeypatch.delenv("FF_MAIL_ENGINE_INBOUND", raising=False)
    assert inbound.start(lambda *a, **k: None) == []


def test_loads_the_real_ingester_modules(monkeypatch):
    monkeypatch.setenv("MAIL_ENGINE_INGEST_DIR", str(ROOT / "ingesters" / "email"))
    pytest.importorskip("redis")
    mod = inbound.load_ingester()
    assert callable(mod.producer_watch_loop) and callable(mod.consumer_loop)


def test_image_ships_the_ingester_and_aiosmtpd():
    dockerfile = (ROOT / "sidecar" / "Dockerfile").read_text()
    assert "COPY ingesters/email/*.py /app/email_ingest/" in dockerfile
    assert "aiosmtpd" in (ROOT / "sidecar" / "requirements.txt").read_text()


def test_attachment_size_limit(monkeypatch):
    from sidecar.app.mail_engine import settings as ms

    async def load():
        return {"host": "127.0.0.1", "port": 25, "security": "none", "username": "", "password": "", "from_addr": "a@b.c"}

    monkeypatch.setattr(ms, "load", load)
    big = [{"filename": "r.pdf", "content_type": "application/pdf", "data": b"x" * (outbound.MAX_ATTACH_BYTES + 1)}]
    out = asyncio.run(outbound.send(to=["x@y.z"], subject="s", text="t", attachments=big))
    assert out["reason"] == "attachment_too_large"


def test_report_mail_goes_through_engine_when_enabled(tmp_path, monkeypatch):
    from sidecar.app.mail import client
    from sidecar.app.reporting import smtp_send

    sent = {}

    async def fake_send(**payload):
        sent.update(payload)
        return {"status": "sent"}

    monkeypatch.setenv("MAIL_ENGINE_URL", "http://mail-engine:8000")
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "t")
    monkeypatch.setattr(client, "send", fake_send)
    pdf = tmp_path / "weekly.pdf"
    pdf.write_bytes(b"%PDF-1.4 test")
    out = asyncio.run(smtp_send.send_report_email(
        recipients=["boss@customer.test"], subject="Weekly", body_text="see attached",
        attachment_path=str(pdf), content_type="application/pdf",
    ))
    assert out["ok"] and out["via"] == "mail-engine"
    assert sent["kind"] == "report" and sent["attachments"][0]["filename"] == "weekly.pdf"
    assert smtp_send.smtp_status()["via"] == "mail-engine"

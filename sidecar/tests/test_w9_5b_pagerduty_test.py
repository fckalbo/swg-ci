"""W9-5b Part 3 (CTO Q3): a PagerDuty test page, ``POST /admin/mail/pagerduty/test``.

Design: docs/design/w9-5b-chat-backend.md §3.

- Superadmin, guarded (``mail.pagerduty_test_sent``); the key never in an answer, a log or the trail.
- The mail engine sends it (sidecars stay off ``mgmt-egress``), through the connect-time pin of chat
  and relay mail (``egress_pin``): one Events API v2 ``trigger`` to the saved region's endpoint
  (``pagerduty.REGIONS``), then a ``resolve`` with the same ``dedup_key``.
- ``accepted`` only for HTTP 202 with JSON ``status == "success"``; anything else is ``not_accepted``
  with a named code. The answer carries Alertmanager's state and a fixed sentence.
- No key: 409 ``not_configured``. No key volume: 409 ``not_available``.
- The key file: 0640, never world-readable; the engine (the writer's uid) and Alertmanager (the
  group) read it, no one else.

PagerDuty is a local HTTPS mock on 127.0.0.1 with a test CA and a certificate for PagerDuty's real
host names. The name answers a public documentation address; only that dial is carried to the mock
(the pin refuses loopback itself). Nothing leaves this host.
"""

from __future__ import annotations

import asyncio
import copy
import datetime as dt
import http.server
import json
import logging
import os
import socket
import ssl
import stat
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import main as app_main
from sidecar.tests import w9_5_chat_harness as h
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_w9_5_pagerduty_console import PD_CONFIG, FakeAlertmanager

pytest.importorskip("requests")
x509 = pytest.importorskip("cryptography.x509")

ROOT = Path(__file__).resolve().parents[2]
PD_TEST = "/admin/mail/pagerduty/test"
KEY = f"{h.CANARY}pagerdutytestkey000001"
US_HOST, EU_HOST = "events.pagerduty.com", "events.eu.pagerduty.com"
US_ADDR, EU_ADDR = "198.51.100.30", "198.51.100.31"
TLS_PHRASE = "The receiver's certificate could not be checked or was refused"
NOTE = "This proves the key and the region; it does not prove that the alert service has loaded the key."


# --- a test CA and an HTTPS PagerDuty on 127.0.0.1 ---------------------------------------------------


def _ca_and_leaf(tmp: Path, hosts: list[str], tag: str) -> tuple[Path, Path, Path]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"W9-5b test CA {tag}")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
          .not_valid_after(now + dt.timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in hosts]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_pem, crt, kpem = tmp / f"ca-{tag}.pem", tmp / f"leaf-{tag}.pem", tmp / f"leaf-{tag}.key"
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    crt.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    kpem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return ca_pem, crt, kpem


class MockPagerDuty:
    """Answers each Events API v2 post with the next scripted answer; records what it got."""

    def __init__(self, crt: Path, key: Path) -> None:
        self.answers: list[tuple[int, Any]] = []
        self.got: list[dict[str, Any]] = []
        self.sni: list[str | None] = []
        self.delay = 0.0
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a) -> None:  # quiet
                return

            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                mock.got.append({"path": self.path, "host": self.headers.get("Host"),
                                 "content_type": self.headers.get("Content-Type"), "body": json.loads(raw or b"{}")})
                if mock.delay:
                    time.sleep(mock.delay)
                code, body = mock.answers.pop(0) if mock.answers else (202, {"status": "success"})
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                try:
                    self.send_response(code)
                    if code in (301, 302):
                        self.send_header("Location", "https://elsewhere.example.test/v2/enqueue")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(crt), str(key))

        def _sni(_sock, name, _ctx) -> None:
            mock.sni.append(name)

        ctx.sni_callback = _sni
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def pd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """The key volume with a saved key, PagerDuty's names on public addresses, the mock behind them."""
    import requests.adapters

    from sidecar.app.mail import pagerduty

    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.11")
    key_dir = tmp_path / "alertmanager-pagerduty"
    key_dir.mkdir()
    os.chmod(key_dir, 0o2750)
    monkeypatch.setattr(pagerduty, "KEY_DIR", key_dir)
    pagerduty.save_key(KEY, "us")
    ca, crt, kpem = _ca_and_leaf(tmp_path, [US_HOST, EU_HOST], "good")
    # The test CA stands in for the public roots (the send itself never reads a bundle from the env).
    monkeypatch.setattr(requests.adapters, "DEFAULT_CA_BUNDLE_PATH", str(ca))
    mock = MockPagerDuty(crt, kpem)
    table = {US_HOST: [US_ADDR], EU_HOST: [EU_ADDR]}

    def _getaddrinfo(host, port, *_a, **_k):
        if host not in table:
            raise socket.gaierror(f"fixture resolver: no answer for {host}")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, int(port or 443)))
                for a in table[host]]

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo)
    real_connect = socket.socket.connect
    dials: list[tuple] = []
    state = {"refuse": False}

    def _connect(sock, address):
        peer = tuple(address)[:2]
        dials.append(peer)
        if peer in ((US_ADDR, 443), (EU_ADDR, 443)) and not state["refuse"]:
            return real_connect(sock, ("127.0.0.1", mock.port))
        raise ConnectionRefusedError("fixture: no network in tests")

    monkeypatch.setattr(socket.socket, "connect", _connect)
    try:
        yield {"dir": key_dir, "mock": mock, "dials": dials, "table": table, "state": state, "tmp": tmp_path}
    finally:
        mock.close()


def _send() -> dict[str, Any]:
    from sidecar.app.mail_engine import pagerduty_page

    return asyncio.run(pagerduty_page.send_test())


def _not_ready(code: str) -> None:
    from sidecar.app.mail_engine import pagerduty_page

    with pytest.raises(pagerduty_page.NotReady) as err:
        _send()
    assert err.value.code == code
    assert h.CANARY not in str(err.value)


# --- the engine's send --------------------------------------------------------------------------------


def test_a_trigger_then_a_resolve_with_the_same_dedup_key(pd, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    out = _send()
    assert out["result"] == "accepted" and out["reason"] is None and out["http_status"] == 202, out
    assert out["resolve"]["result"] == "accepted", out
    assert out["region"] == "us"
    trigger, resolve = pd["mock"].got
    assert trigger["path"] == resolve["path"] == "/v2/enqueue"
    assert trigger["host"] == US_HOST and pd["mock"].sni and set(pd["mock"].sni) == {US_HOST}
    assert set(pd["dials"]) == {(US_ADDR, 443)}, "only the checked address is dialled"
    t, r = trigger["body"], resolve["body"]
    assert t["event_action"] == "trigger" and r["event_action"] == "resolve"
    assert t["routing_key"] == KEY and r["routing_key"] == KEY
    assert t["dedup_key"] == r["dedup_key"] == out["dedup_key"] and t["dedup_key"].startswith("amastan-test-")
    assert "Amastan test" in t["payload"]["summary"]
    assert t["payload"]["severity"] == "info" and t["payload"]["source"]
    assert set(t) == {"routing_key", "event_action", "dedup_key", "payload"}
    assert set(t["payload"]) == {"summary", "source", "severity"}, "nothing else (no user names) is sent"
    assert set(r) == {"routing_key", "event_action", "dedup_key"}
    assert h.CANARY not in json.dumps(out) and h.CANARY not in caplog.text, "the key was answered or logged"


def test_the_eu_region_goes_to_the_eu_endpoint(pd) -> None:
    from sidecar.app.mail import pagerduty

    pagerduty.save_key(KEY, "eu")
    out = _send()
    assert out["result"] == "accepted" and out["region"] == "eu", out
    assert {g["host"] for g in pd["mock"].got} == {EU_HOST}
    assert set(pd["dials"]) == {(EU_ADDR, 443)}
    assert pagerduty.REGIONS["eu"].startswith(f"https://{EU_HOST}/")


@pytest.mark.parametrize(
    "answer,code",
    [
        pytest.param((400, {"status": "invalid event", "message": "Event object is invalid"}), "invalid_key", id="400"),
        pytest.param((429, {"status": "throttled"}), "rate_limited", id="429"),
        pytest.param((500, {"status": "error"}), "unexpected_answer", id="500"),
        pytest.param((200, {"status": "success"}), "unexpected_answer", id="200-not-202"),
        pytest.param((202, {"status": "invalid"}), "unexpected_answer", id="202-not-success"),
        pytest.param((202, b"<html>not json</html>"), "unexpected_answer", id="202-not-json"),
        pytest.param((202, [1, 2]), "unexpected_answer", id="202-json-not-object"),
        pytest.param((302, b""), "unexpected_answer", id="redirect-not-followed"),
    ],
)
def test_anything_but_202_success_is_not_accepted_with_a_named_code(pd, answer, code: str) -> None:
    pd["mock"].answers = [answer]
    out = _send()
    assert out["result"] == "not_accepted" and out["reason"] == code, out
    assert out["http_status"] == answer[0]
    assert out["resolve"] == {"result": "not_sent", "reason": None, "http_status": None}
    assert len(pd["mock"].got) == 1, "a resolve (or a redirect) was sent after a refused trigger"
    assert "message" not in out and "Event object" not in json.dumps(out), "PagerDuty's body was passed on"


def test_a_refused_resolve_is_reported_on_its_own(pd) -> None:
    pd["mock"].answers = [(202, {"status": "success"}), (429, {"status": "throttled"})]
    out = _send()
    assert out["result"] == "accepted"
    assert out["resolve"] == {"result": "not_accepted", "reason": "rate_limited", "http_status": 429}


def test_a_slow_answer_is_timeout(pd, monkeypatch) -> None:
    from sidecar.app.mail_engine import pagerduty_page

    monkeypatch.setattr(pagerduty_page, "READ_TIMEOUT_S", 0.3)
    pd["mock"].delay = 1.5
    out = _send()
    assert (out["result"], out["reason"], out["http_status"]) == ("not_accepted", "timeout", None), out


def test_the_timeouts_are_explicit_and_bounded() -> None:
    from sidecar.app.mail_engine import egress_pin, pagerduty_page

    assert 0 < pagerduty_page.CONNECT_TIMEOUT_S <= 10 and 0 < pagerduty_page.READ_TIMEOUT_S <= 15
    assert pagerduty_page.CALL_TIMEOUT_S >= (egress_pin.LOOKUP_TIMEOUT_S + pagerduty_page.CONNECT_TIMEOUT_S
                                             + pagerduty_page.READ_TIMEOUT_S)
    assert pagerduty_page.CALL_TIMEOUT_S <= 30


def test_a_refused_connection_is_unreachable(pd) -> None:
    pd["state"]["refuse"] = True
    out = _send()
    assert (out["result"], out["reason"]) == ("not_accepted", "unreachable"), out
    assert pd["mock"].got == []


def test_a_receiver_that_refuses_the_handshake_is_tls_failed(pd, monkeypatch) -> None:
    """Ruling W9-5B TLS: a TLS failure has its own code and plain words, not "unreachable"."""
    import ssl as _ssl

    import urllib3.connection

    def _refuse(*_a, **_k):
        raise _ssl.SSLError(_ssl.SSL_ERROR_SSL, "fixture: handshake refused by the receiver")

    monkeypatch.setattr(urllib3.connection, "ssl_wrap_socket", _refuse)
    out = _send()
    assert (out["result"], out["reason"], out["detail"]) == ("not_accepted", "tls_failed", TLS_PHRASE), out
    assert pd["mock"].got == []


def test_the_test_page_passes_the_same_address_check_as_chat_and_mail(pd, monkeypatch) -> None:
    """Ruling W9-5B R-A: one rule for every mail-engine sender. The page's resolved address goes through
    W9-1's _refused_reason and _own_address_kind (via egress_pin.connect, as chat and relay mail do),
    and their verdict is the page's."""
    from sidecar.app.mail_engine import egress_pin
    from sidecar.app.workers import siem_forwarder

    seen: list[tuple[str, str]] = []
    real_refused, real_own = siem_forwarder._refused_reason, siem_forwarder._own_address_kind
    monkeypatch.setattr(siem_forwarder, "_refused_reason", lambda a: seen.append(("refused", a)) or real_refused(a))
    monkeypatch.setattr(siem_forwarder, "_own_address_kind", lambda a: seen.append(("own", a)) or real_own(a))
    dials: list[tuple] = []
    real_connect = egress_pin.connect

    def _connect(host, port, *a, **k):
        dials.append((host, port))
        return real_connect(host, port, *a, **k)

    monkeypatch.setattr(egress_pin, "connect", _connect)
    out = _send()
    assert out["result"] == "accepted", out
    assert ("refused", US_ADDR) in seen and ("own", US_ADDR) in seen, seen
    assert dials and set(dials) == {(US_HOST, 443)}, dials
    got = len(pd["mock"].got)
    monkeypatch.setattr(siem_forwarder, "_own_address_kind", lambda _a: "management-plane")
    out = _send()
    assert (out["result"], out["reason"]) == ("not_accepted", "address_refused"), out
    assert len(pd["mock"].got) == got, "the page was sent past the shared rule's refusal"
    for rel in ("sidecar/app/mail_engine/chat.py", "sidecar/app/mail_engine/outbound.py"):
        assert "egress_pin.connect(" in (ROOT / rel).read_text(encoding="utf-8"), rel
    src = (ROOT / "sidecar/app/mail_engine/pagerduty_page.py").read_text(encoding="utf-8")
    assert "chat._send_guard()" in src and "verify=" not in src and "proxies" not in src


def test_a_certificate_that_cannot_be_verified_receives_nothing(pd, monkeypatch) -> None:
    import requests.adapters

    other_ca, _crt, _key = _ca_and_leaf(pd["tmp"], [US_HOST], "other")
    monkeypatch.setattr(requests.adapters, "DEFAULT_CA_BUNDLE_PATH", str(other_ca))
    out = _send()
    assert (out["result"], out["reason"]) == ("not_accepted", "tls_failed"), out
    assert out["detail"] == TLS_PHRASE
    assert pd["mock"].got == [], "a destination whose certificate cannot be verified received the page"


def test_the_environment_cannot_switch_the_certificate_check_or_add_a_proxy(pd, monkeypatch) -> None:
    import requests.adapters

    other_ca, _crt, _key = _ca_and_leaf(pd["tmp"], [US_HOST], "env")
    monkeypatch.setattr(requests.adapters, "DEFAULT_CA_BUNDLE_PATH", str(other_ca))
    good = sorted(pd["tmp"].glob("ca-good.pem"))[0]
    for var in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.setenv(var, str(good))  # would make the mock's certificate trusted if honoured
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(var, "http://proxy.corp.test:3128")
    out = _send()
    assert out["reason"] == "tls_failed" and pd["mock"].got == [], out
    assert set(pd["dials"]) == {(US_ADDR, 443)}, f"a proxy or another address was dialled: {pd['dials']}"


@pytest.mark.parametrize("inside", ["127.0.0.1", "169.254.169.254", "192.0.2.10", "::1"])
def test_the_pin_refuses_an_internal_answer_and_nothing_is_dialled(pd, inside: str) -> None:
    from sidecar.app.mail_engine import egress_pin

    pd["table"][US_HOST] = [inside]
    out = _send()
    assert (out["result"], out["reason"]) == ("not_accepted", "address_refused"), out
    assert out["detail"] == egress_pin.PHRASES["address_refused"]
    assert pd["dials"] == [] and pd["mock"].got == []
    assert inside not in json.dumps(out)


def test_a_name_that_does_not_resolve_is_cannot_resolve(pd) -> None:
    pd["table"].pop(US_HOST)
    out = _send()
    assert (out["result"], out["reason"]) == ("not_accepted", "cannot_resolve"), out
    assert pd["dials"] == []


def test_unknown_own_addresses_send_nothing(pd, monkeypatch) -> None:
    monkeypatch.delenv("SWG_DATA_IP")
    out = _send()
    assert (out["result"], out["reason"]) == ("not_accepted", "own_addresses_unknown"), out
    assert pd["dials"] == []


def test_no_key_volume_is_not_available(pd, monkeypatch, tmp_path) -> None:
    from sidecar.app.mail import pagerduty

    monkeypatch.setattr(pagerduty, "KEY_DIR", tmp_path / "no-such-volume")
    _not_ready("not_available")
    assert pd["dials"] == []


def test_no_key_saved_is_not_configured(pd) -> None:
    from sidecar.app.mail import pagerduty

    pagerduty.remove_key()
    _not_ready("not_configured")
    (pd["dir"] / "routing.key").write_text("")
    _not_ready("not_configured")
    assert pd["dials"] == []


def test_a_key_the_engine_cannot_read_is_named(pd) -> None:
    if os.geteuid() == 0:
        pytest.skip("root reads any file: the unreadable case cannot be shown as root")
    os.chmod(pd["dir"] / "routing.key", 0o000)
    try:
        _not_ready("key_unreadable")
    finally:
        os.chmod(pd["dir"] / "routing.key", 0o640)
    assert pd["dials"] == []


def test_a_region_file_it_cannot_use_is_named(pd) -> None:
    (pd["dir"] / "region").write_text("mars")
    _not_ready("region_not_valid")
    assert pd["dials"] == []


# --- the key file's mode and who can read it ---------------------------------------------------------

SIDECAR_UID, AM_UID, AM_GID = 10005, 65534, 65534


def _may_read(mode: int, owner: int, group: int, uid: int, gids: set[int]) -> bool:
    """POSIX permission bits for a non-root process (owner bits, else group bits, else other bits)."""
    if uid == owner:
        return bool(mode & stat.S_IRUSR)
    if group in gids:
        return bool(mode & stat.S_IRGRP)
    return bool(mode & stat.S_IROTH)


def test_the_key_file_is_0640_and_never_world_readable(pd) -> None:
    for name in ("routing.key", "region"):
        st = (pd["dir"] / name).stat()
        assert stat.S_IMODE(st.st_mode) == 0o640, (name, oct(st.st_mode))
        assert not st.st_mode & (stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH), name
        assert st.st_gid == pd["dir"].stat().st_gid, "the file does not take the directory's group"
    assert os.access(pd["dir"] / "routing.key", os.R_OK), "the writer's own uid cannot read the key"


def test_the_layout_lets_the_engine_and_alertmanager_read_it_and_no_one_else() -> None:
    """The compose files and the image give: directory 10005:65534 2750 (init), file 0640 written by
    uid 10005 (sidecar-a); the mail engine runs the same image as uid 10005 (owner bits), Alertmanager
    as 65534 (group bits). Every other uid of the stack has no bit."""
    import re

    import yaml

    from sidecar.app.mail import pagerduty

    module = yaml.safe_load((ROOT / "compose/modules/alertmanager-pagerduty.yml").read_text())
    init = module["services"]["alertmanager-pagerduty-init"]
    cmd = " ".join(init["command"])
    assert f"chown {SIDECAR_UID}:{AM_GID} /pagerduty" in cmd and "chmod 2750 /pagerduty" in cmd, cmd
    dockerfile = (ROOT / "sidecar/Dockerfile").read_text()
    assert re.search(rf"^USER {SIDECAR_UID}\s*$", dockerfile, re.M), "the sidecar image's uid moved"
    base = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    engine = base["services"]["mail-engine"]
    assert engine["build"]["dockerfile"] == "sidecar/Dockerfile" and "user" not in engine, engine.get("user")
    class _ComposeTags(yaml.SafeLoader):
        """Compose's own tags (!override, !reset) read as the plain value."""

    _ComposeTags.add_multi_constructor("!", lambda loader, _tag, node: (
        loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode)
        else loader.construct_mapping(node) if isinstance(node, yaml.MappingNode)
        else loader.construct_scalar(node)))
    for pack in ("compose/community/appliance-services.yml",):
        svc = (yaml.load((ROOT / pack).read_text(), Loader=_ComposeTags)["services"] or {}).get("mail-engine") or {}
        assert str(svc.get("image", "")).startswith("amastan/sidecar:") and "user" not in svc, (pack, svc)
    assert "pagerduty" not in json.dumps(base["services"]["mail-engine"]), "the base file changed"

    mode = 0o640
    assert _may_read(mode, SIDECAR_UID, AM_GID, SIDECAR_UID, {0}), "the mail engine cannot read the key"
    assert _may_read(mode, SIDECAR_UID, AM_GID, AM_UID, {AM_GID}), "Alertmanager cannot read the key"
    for uid, gids in ((10004, {10004}), (1000, {1000}), (999, {999}), (472, {0}), (65532, {65532})):
        assert not _may_read(mode, SIDECAR_UID, AM_GID, uid, gids), (uid, gids)
    assert pagerduty.KEY_DIR == Path("/var/lib/swg/alertmanager-pagerduty")


# --- the console route ---------------------------------------------------------------------------------


@pytest.fixture
def console(pd, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from sidecar.app.mail import client as mail_client
    from sidecar.app.mail import pagerduty
    from sidecar.app.mail_engine import service
    from sidecar.app.modules import effective

    session_env(monkeypatch, tmp_path, [account("root", ["superadmin"]), account("ops", ["admin"]),
                                        account("aud", ["auditor"])])
    monkeypatch.setattr(effective, "module_enabled", lambda _module_id: True)
    monkeypatch.setenv("MAIL_ENGINE_URL", "http://mail-engine.test")
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "fixture-engine-token")
    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    monkeypatch.setenv("ALERTMANAGER_URL", "http://alertmanager.test:9093")
    am = FakeAlertmanager()
    am.config = PD_CONFIG
    monkeypatch.setattr(pagerduty, "_client",
                        lambda: httpx.AsyncClient(transport=httpx.MockTransport(am.handler), timeout=3.0))
    engine_calls: list[str] = []

    def _client(*, timeout=None, **_kw):
        async def _hook(request):
            engine_calls.append(request.url.path)
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=service.app), timeout=timeout,
                                 event_hooks={"request": [_hook]})

    import types

    monkeypatch.setattr(mail_client, "httpx", types.SimpleNamespace(AsyncClient=_client, HTTPError=httpx.HTTPError))
    rows: list[dict] = []
    real = admin_audit_chain.record_admin_change

    async def record(*a, **k):
        rows.append(copy.deepcopy(k))
        return await real(*a, **k)

    monkeypatch.setattr(admin_audit_chain, "record_admin_change", record)
    return {**pd, "am": am, "rows": rows, "engine_calls": engine_calls}


def test_the_route_is_on_the_mail_control_router() -> None:
    from sidecar.app.mail.routes import router

    assert ("control", router) in app_main.ROUTER_GROUPS
    assert any(getattr(r, "path", "") == PD_TEST and "POST" in getattr(r, "methods", ()) for r in router.routes)


def test_a_superadmin_sends_a_test_page_and_gets_the_alert_service_state(console, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(PD_TEST, headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["result"] == "accepted" and out["resolve"]["result"] == "accepted", out
    assert out["note"] == NOTE
    assert out["alert_service"]["state"] == "active" and out["alert_service"]["receiver_loaded"] is True
    assert console["engine_calls"] == ["/v1/pagerduty/test"], "the engine, not the sidecar, sends the page"
    assert [g["body"]["event_action"] for g in console["mock"].got] == ["trigger", "resolve"]
    for got in console["mock"].got:
        assert got["body"]["routing_key"] == KEY, "the engine did not read the saved key"
    started, done = [x["details"] for x in console["rows"] if x.get("action") == "mail.pagerduty_test_sent"]
    assert started["state"] == "started" and started["region"] == "us"
    assert (done["state"], done["result"], done["resolve"], done["region"]) == ("completed", "accepted",
                                                                                 "accepted", "us"), done
    assert h.CANARY not in r.text, "the key in the answer"
    assert h.CANARY not in json.dumps(console["rows"], default=str), "the key in the trail"
    assert h.CANARY not in caplog.text, "the key in the log"


def test_the_answer_says_not_accepted_and_still_carries_the_state(console) -> None:
    console["mock"].answers = [(400, {"status": "invalid event", "errors": [KEY]})]
    console["am"].config = "route:\n  receiver: ui-only\nreceivers:\n  - name: ui-only\n"
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(PD_TEST, headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    out = r.json()
    assert (out["result"], out["reason"]) == ("not_accepted", "invalid_key")
    assert out["alert_service"]["state"] == "saved_waiting_for_alert_service" and out["note"] == NOTE
    assert h.CANARY not in r.text


def test_only_a_superadmin_may_send_it(console) -> None:
    with TestClient(app_main.app) as client:
        for user in ("ops", "aud"):
            sid = login(client, user)[1]
            assert client.post(PD_TEST, headers=cookie_header(sid)).status_code == 403, user
    assert console["mock"].got == [] and console["engine_calls"] == []


def test_trail_down_sends_nothing(console, monkeypatch) -> None:
    monkeypatch.setattr(admin_audit_chain, "record_admin_change", AsyncMock(side_effect=RuntimeError("trail down")))
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.post(PD_TEST, headers=cookie_header(sid)).status_code == 503
    assert console["mock"].got == [] and console["engine_calls"] == [] and console["dials"] == []


def test_no_key_is_409_not_configured_and_nothing_is_sent(console) -> None:
    from sidecar.app.mail import pagerduty

    pagerduty.remove_key()
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(PD_TEST, headers=cookie_header(sid))
    assert r.status_code == 409 and "not_configured" in r.text, r.text
    assert console["mock"].got == [] and console["dials"] == []
    states = [x["details"]["state"] for x in console["rows"] if x.get("action") == "mail.pagerduty_test_sent"]
    assert states == ["started", "failed"]


def test_a_layout_without_pagerduty_is_409_not_available(console, monkeypatch, tmp_path) -> None:
    from sidecar.app.mail import pagerduty

    monkeypatch.setattr(pagerduty, "KEY_DIR", tmp_path / "no-volume-on-this-layout")
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(PD_TEST, headers=cookie_header(sid))
    assert r.status_code == 409 and "not_available" in r.text, r.text
    assert pagerduty.MESSAGES["not_available"] in r.text
    assert console["engine_calls"] == [] and console["mock"].got == []


def test_the_engine_route_needs_its_token_and_takes_no_key(console) -> None:
    from sidecar.app.mail_engine import service

    async def _calls():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service.app),
                                     base_url="http://mail-engine.test", timeout=60.0) as engine:
            no_token = await engine.post("/v1/pagerduty/test")
            with_key = await engine.post("/v1/pagerduty/test", headers={"X-SWG-Internal-Token": "fixture-engine-token"},
                                         json={"routing_key": "OTHERKEYotherkeyOTHERKEY00"})
            return no_token, with_key

    no_token, r = asyncio.run(_calls())
    assert no_token.status_code == 401
    assert r.status_code == 200 and r.json()["result"] == "accepted", r.text
    assert {g["body"]["routing_key"] for g in console["mock"].got} == {KEY}, "a key from the request was used"


# --- ruling W9-5B R-B: no more silent failure (Alertmanager's failed PagerDuty notifications) ---------


def _status(pd, monkeypatch, *, config: str, metrics: str | None = None, down: bool = False) -> dict:
    from sidecar.app.mail import pagerduty

    am = FakeAlertmanager()
    am.config = config
    if metrics is not None:
        am.metrics = metrics
    am.down = down
    monkeypatch.setattr(pagerduty, "_client",
                        lambda: httpx.AsyncClient(transport=httpx.MockTransport(am.handler), timeout=3.0))
    monkeypatch.setenv("ALERTMANAGER_URL", "http://alertmanager.test:9093")
    return asyncio.run(pagerduty.status())


def test_the_status_says_how_many_pages_alertmanager_failed_to_deliver(pd, monkeypatch) -> None:
    out = _status(pd, monkeypatch, config=PD_CONFIG)
    assert out["state"] == "active"
    assert out["failed_pages"] == 3, out
    assert out["failed_pages_by_reason"] == {"clientError": 1, "serverError": 2}, out
    assert "alertmanager_notifications_failed_total" in out["failed_pages_note"]
    assert "since" in out["failed_pages_note"], "the count is since Alertmanager started: say so"
    assert h.CANARY not in json.dumps(out)


def test_no_failed_page_is_zero_and_an_unknown_count_is_null(pd, monkeypatch) -> None:
    ok = 'alertmanager_notifications_total{integration="pagerduty"} 4\n'
    out = _status(pd, monkeypatch, config=PD_CONFIG, metrics=ok)
    assert (out["failed_pages"], out["failed_pages_by_reason"]) == (0, {}), out
    out = _status(pd, monkeypatch, config="route:\n  receiver: ui-only\nreceivers:\n  - name: ui-only\n")
    assert out["failed_pages"] is None, "no PagerDuty receiver loaded: there is no count to show"
    out = _status(pd, monkeypatch, config=PD_CONFIG, down=True)
    assert out["state"] == "alert_service_unreachable" and out["failed_pages"] is None, out

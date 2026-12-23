"""W9-1e round 2: only the export-only process sends, and only on a ready management egress path.

Design: docs/design/w9-1-siem-tls.md §12.2-§12.4. Written before the code: must fail on 6c46734a.
- In a sidecar (``SIEM_EXPORT_IN_PROCESS=0``) nothing is sent: ``not_export_process``.
- In the exporter (``SWG_SIEM_EXPORTER=1``) nothing is sent until the host says the management
  egress path is ready with the management address as source: ``egress_not_ready``.
- Refused events are held (spill), never dropped, never sent another way.
- The Test button in a sidecar asks the exporter; it never sends itself. The exporter takes the
  destination from the stored config only, allows one test per 10 s per box, and applies privacy.
- The SIEM forwarder idles in a sidecar: no consumer, no checkpoint hook (checkpoints are read by
  the exporter from Mongo, test_w9_1e_audit_checkpoint_export.py).
- R3 item 4: SIEM_EXPORT_IN_PROCESS=1 only lets a process run the loop; with SWG_MGMT_IP set every
  real send still needs the ready egress state.
- R3 item 10: the exporter reads the egress state before every send, so a late overlap that flips
  it to not_ready stops sending.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.test_w9_1_siem_tls import (  # noqa: F401  (fixtures)
    FAKE_IP,
    NAME,
    _cfg,
    _ev,
    _FakeHttp,
    _store,
    _waiting,
    add_rpop,
    env,
    net,
)

MGMT = "10.0.2.15"
DATA = "10.0.2.16"
SUBNET = "172.31.4.0/28"
UDP = {"destination_type": "syslog", "syslog_transport": "udp", "syslog_host": NAME, "syslog_port": 514, "format": "json"}


@pytest.fixture
def in_sidecar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SIEM_EXPORT_IN_PROCESS", "0")
    monkeypatch.delenv("SWG_SIEM_EXPORTER", raising=False)


@pytest.fixture
def in_exporter(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    state = tmp_path / "mgmt-egress.json"
    monkeypatch.setenv("SWG_SIEM_EXPORTER", "1")
    monkeypatch.setenv("SWG_MGMT_IP", MGMT)
    monkeypatch.setenv("SWG_MGMT_EGRESS", "on")  # R4e: set by the mgmt-egress overlay only
    monkeypatch.setenv("SWG_MGMT_EGRESS_SUBNET", SUBNET)
    monkeypatch.setenv("SIEM_MGMT_EGRESS_STATE", str(state))
    return state


def test_a_sidecar_never_sends_syslog(env, in_sidecar) -> None:
    _store(env, **UDP)
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)]))
    assert ok is False
    assert env.net.datagram_endpoints == [] and env.net.connects == []
    assert "not_export_process" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1, "held for the exporter, not dropped"


def test_the_code_default_is_fail_closed(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """CTO ruling W9-1 R2: unset SIEM_EXPORT_IN_PROCESS means 0. Removes the conftest opt-in."""
    monkeypatch.delenv("SIEM_EXPORT_IN_PROCESS", raising=False)
    monkeypatch.delenv("SWG_SIEM_EXPORTER", raising=False)
    _store(env, **UDP)
    ok = asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)]))
    assert ok is False, "with neither flag set the process must not send"
    assert env.net.datagram_endpoints == [] and env.net.connects == []
    assert "not_export_process" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1, "held for the exporter, not dropped"


def test_a_sidecar_never_posts_a_webhook(env, in_sidecar) -> None:
    _store(env, destination_type="webhook", webhook_url=f"https://{NAME}/hook")
    client = _FakeHttp()
    ok = asyncio.run(siem._deliver_siem_events(client, [_ev(1)]))
    assert ok is False
    assert client.posts == []
    assert "not_export_process" in str(_cfg(env).get("last_error"))
    assert _waiting() == 1


def test_the_exporter_waits_for_a_ready_management_egress(env, in_exporter: Path) -> None:
    _store(env, **UDP)
    # No state file: the host firewall has not set up the management egress path.
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    assert env.net.datagram_endpoints == []
    assert "egress_not_ready" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1
    # Ready, with the management address as source: it sends.
    in_exporter.write_text(json.dumps({"state": "ready", "src": MGMT, "iface": "ens3", "subnet": SUBNET}))
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(2)])) is True
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)]


@pytest.mark.parametrize(
    "state",
    [
        {"state": "not_ready", "src": MGMT, "subnet": SUBNET, "reason": "subnet_collision:10.213.80.0/24"},
        {"state": "ready", "src": DATA, "subnet": SUBNET},  # never the data address
        {"state": "ready", "src": MGMT, "subnet": "172.31.5.0/28"},  # not this bridge
    ],
)
def test_the_exporter_refuses_a_wrong_egress_state(env, in_exporter: Path, state: dict) -> None:
    in_exporter.write_text(json.dumps(state))
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    assert env.net.datagram_endpoints == []
    assert "egress_not_ready" in str(_cfg(env).get("last_error"))
    assert _waiting() == 1


def test_the_test_button_in_a_sidecar_asks_the_exporter(env, in_sidecar, monkeypatch) -> None:
    monkeypatch.setenv("SIEM_EXPORTER_TEST_TIMEOUT_SEC", "0.3")
    calls: list[dict] = []

    async def _syslog(lines, **kw):
        calls.append(kw)
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    _store(env, **UDP)
    with TestClient(app_main.app) as client:
        r = client.post("/admin/integrations/log-export/test", headers=env.auth)
    assert r.status_code == 200, r.text
    assert calls == [], "the sidecar must not send the test itself"
    body = r.json()
    assert body.get("status") == "not_sent"
    assert "exporter_unavailable" in json.dumps(body)
    assert env.net.datagram_endpoints == []


def test_the_forwarder_idles_in_a_sidecar(env, in_sidecar, monkeypatch) -> None:
    """R3 item 1 (P0): the sidecar installs no checkpoint hook and opens no change stream. Nothing is
    lost by that: every checkpoint is in admin_audit_checkpoints before any export, and the exporter
    reads it from there by change stream (resume token in Redis, gap on HistoryLost)."""
    from sidecar.app import admin_audit_chain

    hooks: list = []
    consumers: list = []
    monkeypatch.setattr(admin_audit_chain, "register_checkpoint_export_hook", hooks.append)
    # raising=False: the code PR may remove the unused hook functions and this flag (§13.1).
    monkeypatch.setattr(siem, "_audit_checkpoint_hook_installed", False, raising=False)

    async def _run() -> None:
        # The fake consumer asks the loop to stop, so a loop that does start consumers (the code
        # before this change) ends instead of spinning: the test fails, it never hangs.
        stop = asyncio.Event()
        monkeypatch.setattr(siem.database, "shutdown_event", stop)

        async def _consumers(*_a, **_k):
            consumers.append(1)
            stop.set()
            await asyncio.sleep(0)

        monkeypatch.setattr(siem, "_parallel_siem_consumers", _consumers)
        await asyncio.wait_for(siem.siem_forwarder_task(), timeout=5.0)

    monkeypatch.setattr(siem.database, "background_leader", True)
    _store(env, **UDP)
    asyncio.run(_run())
    assert hooks == [], "a sidecar installs no checkpoint hook"
    assert consumers == [], "a sidecar opens no change stream"
    assert getattr(siem, "_audit_checkpoint_hook_installed", False) is False


def test_in_process_sending_still_needs_a_ready_egress(env, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R3 item 4: IN_PROCESS=1 (conftest opt-in) means "may run the loop", not "skip the egress gate"."""
    assert os.environ.get("SIEM_EXPORT_IN_PROCESS") == "1"
    monkeypatch.setenv("SWG_MGMT_IP", MGMT)
    monkeypatch.setenv("SIEM_MGMT_EGRESS_STATE", str(tmp_path / "absent.json"))
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    assert env.net.datagram_endpoints == []
    assert "egress_not_ready" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1


def test_a_late_overlap_stops_sending(env, in_exporter: Path) -> None:
    """R3 item 10: refresh (every 30 s) flips the state file to not_ready on a late overlap; the
    exporter reads it before every send, never only at start."""
    in_exporter.write_text(json.dumps({"state": "ready", "src": MGMT, "iface": "ens3", "subnet": SUBNET}))
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is True
    in_exporter.write_text(
        json.dumps(
            {"state": "not_ready", "src": MGMT, "subnet": SUBNET, "reason": "subnet_collision:host_route:172.31.4.0/26"}
        )
    )
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(2)])) is False
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)], "only the first send left"
    assert "subnet_collision" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1


# ---------- R3 item 6: the exporter's Test worker ----------

TEST_REQ = "swg:siem:test:req"


def _test_request(env, rid: str, **forged) -> None:
    import time as _time

    env.redis.lists.setdefault(TEST_REQ, []).insert(0, json.dumps({"id": rid, "at": _time.time(), **forged}))


def _test_result(env, rid: str) -> dict:
    raw = env.redis.kv.get(f"swg:siem:test:res:{rid}")
    assert raw, f"no result for {rid}"
    return json.loads(raw)


@pytest.fixture
def exporter_ready(env, in_exporter: Path) -> Path:
    in_exporter.write_text(json.dumps({"state": "ready", "src": MGMT, "iface": "ens3", "subnet": SUBNET}))
    add_rpop(env.redis)
    return in_exporter


def test_the_test_worker_takes_the_destination_from_the_stored_config_only(env, exporter_ready) -> None:
    _store(env, **UDP)
    _test_request(
        env,
        "t1",
        syslog_host="evil.example",
        syslog_port=1,
        webhook_url="https://evil.example/hook",
        destination_type="webhook",
        cfg={"syslog_host": "evil.example"},
    )
    asyncio.run(siem.siem_test_worker_once())
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)], "the forged destination is ignored"
    assert _test_result(env, "t1").get("status") == "ok"


def test_the_test_worker_allows_one_test_per_ten_seconds(env, exporter_ready) -> None:
    _store(env, **UDP)
    _test_request(env, "t1")
    _test_request(env, "t2")
    asyncio.run(siem.siem_test_worker_once())
    asyncio.run(siem.siem_test_worker_once())
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)], "one test per 10 s per box"
    assert _test_result(env, "t1").get("status") == "ok"
    second = _test_result(env, "t2")
    assert second.get("status") == "not_sent" and second.get("error") == "rate_limited", second


def test_the_test_worker_applies_privacy(env, exporter_ready, monkeypatch) -> None:
    lines: list[str] = []

    async def _syslog(batch, **_kw):
        lines.extend(str(x) for x in batch)
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    from sidecar.app.integrations.log_export import seal_secret

    # Harness: the row as a PUT writes it (every save seals a per-destination secret, §4).
    secret = seal_secret(os.urandom(32).hex(), "privacy_key")
    _store(env, **UDP, privacy_user_code=True, privacy_no_url_path=True, privacy_secret_enc=secret)
    _test_request(env, "t1")
    asyncio.run(siem.siem_test_worker_once())
    assert len(lines) == 1, lines
    assert "Administrator" not in lines[0], "the sample user is coded on the Test path too"
    assert json.loads(lines[0])["user_id"].startswith("usr_")


def test_user_codes_without_a_readable_secret_send_nothing(env, exporter_ready, monkeypatch) -> None:
    """Round 2 (fail closed, design §4): user codes on and no secret that can be read, or one that
    cannot be decrypted, is privacy_secret_unavailable; no clear name and no made-up secret."""
    lines: list[str] = []

    async def _syslog(batch, **_kw):
        lines.extend(str(x) for x in batch)
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    for extra in ({}, {"privacy_secret_enc": "enc:v1:AAAA"}):
        _store(env, **UDP, privacy_user_code=True, **extra)
        _test_request(env, f"t-{len(extra)}")
        asyncio.run(siem.siem_test_worker_once())
        env.redis.kv.pop("swg:siem:test:rate", None)
        result = _test_result(env, f"t-{len(extra)}")
        assert result["status"] == "not_sent" and result["error"] == "privacy_secret_unavailable", result
    assert lines == []


def test_the_test_worker_sends_the_fixed_sample_and_ignores_a_forged_one(env, exporter_ready, monkeypatch) -> None:
    """R4 item 6 (review A P3): one Test payload shape, {id, at}. The sample is the box's fixed
    ``log_export.sample_export_event()``; a ``sample``, ``event`` or ``lines`` in the request is
    ignored, so a Redis writer cannot make the exporter send its own text to the SIEM."""
    from sidecar.app.integrations import log_export

    lines: list[str] = []

    async def _syslog(batch, **_kw):
        lines.extend(str(x) for x in batch)
        return True

    monkeypatch.setattr(siem, "send_syslog_lines", _syslog)
    _store(env, **UDP, privacy_user_code=False, privacy_no_url_path=False, privacy_blocks_only=False)
    forged = {"event_type": "block", "user_id": "forged-zubair", "url": "https://evil.example/forged/path"}
    _test_request(env, "t1", sample=forged, event=forged, lines=["<13>forged line"])
    asyncio.run(siem.siem_test_worker_once())
    assert len(lines) == 1, lines
    assert "forged" not in lines[0] and "evil.example" not in lines[0], lines[0]
    sent = json.loads(lines[0])
    fixed = log_export.sample_export_event()
    assert (sent.get("event_type"), sent.get("source")) == (fixed["event_type"], fixed["source"]), sent
    result = _test_result(env, "t1")
    assert result.get("status") == "ok"
    assert "forged" not in json.dumps(result), "the result echoes the fixed sample, never the request"


def test_the_route_queues_only_an_id_and_a_time(env, in_sidecar, monkeypatch) -> None:
    """R4 item 6: §12.3 and §13.6 name one request shape. The route sends no sample to the exporter."""
    monkeypatch.setenv("SIEM_EXPORTER_TEST_TIMEOUT_SEC", "0.2")
    _store(env, **UDP)
    with TestClient(app_main.app) as client:
        r = client.post("/admin/integrations/log-export/test", headers=env.auth)
    assert r.status_code == 200, r.text
    queued = env.redis.lists.get(TEST_REQ) or []
    assert len(queued) == 1, queued
    assert set(json.loads(queued[0])) == {"id", "at"}, queued[0]


# ---------- R4 item 8: the close of the egress gate is debounced (60 s), with named states ----------


def _degraded(since: float, reason: str = "mgmt_nic_down") -> dict:
    return {"state": "degraded", "src": MGMT, "iface": "ens3", "subnet": SUBNET, "reason": reason, "not_ready_since": since}


def test_a_degraded_egress_keeps_sending_inside_the_60_seconds(env, in_exporter: Path) -> None:
    """The host writes ``degraded`` for the first 60 s of not-ready after ready (the SNAT stays):
    a short NIC flap or a failed check does not cut exports or Keycloak sign-in."""
    import time as _time

    in_exporter.write_text(json.dumps(_degraded(_time.time() - 20)))
    gate = siem.egress_gate()
    assert (gate.get("open"), gate.get("state"), gate.get("reason")) == (True, "degraded", "mgmt_nic_down"), gate
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is True
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)]


def test_a_degraded_state_older_than_60_seconds_is_closed(env, in_exporter: Path) -> None:
    """Fails closed if the host check stops: the exporter itself never trusts ``degraded`` past
    60 s since ``not_ready_since``, even when the file was not rewritten."""
    import time as _time

    in_exporter.write_text(json.dumps(_degraded(_time.time() - 61)))
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    assert env.net.datagram_endpoints == []
    assert "egress_not_ready:mgmt_nic_down" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1


@pytest.mark.parametrize("since", [None, "soon", -5.0], ids=["missing", "not_a_number", "in_the_future"])
def test_a_degraded_state_without_a_valid_start_is_closed(env, in_exporter: Path, since) -> None:
    import time as _time

    state = _degraded(0)
    state["not_ready_since"] = (_time.time() + 3600) if since == -5.0 else since
    in_exporter.write_text(json.dumps(state))
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    assert env.net.datagram_endpoints == []
    assert "egress_not_ready" in str(_cfg(env).get("last_error"))


# ---------- R4 item 5: no ambient SWG_MGMT_IP inside a test ----------


def test_an_ambient_management_address_never_reaches_a_test() -> None:
    """The conftest autouse fixture clears SWG_MGMT_IP (and the other W9-1e switches), so the gate
    is decided by the test's own fixtures, never by the shell. Depends on the caller's shell: run
    it with SWG_MGMT_IP exported to see it fail without the fixture (the report does)."""
    for name in ("SWG_MGMT_IP", "SWG_SIEM_EXPORTER", "SWG_MGMT_EGRESS_SUBNET", "SIEM_MGMT_EGRESS_STATE"):
        assert name not in os.environ, f"{name} leaked into the test from the shell"


# ---------- R4c item 1: the state file lives in a directory mount; replaced by atomic rename ----------


@pytest.fixture
def egress_dir(env, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """The exporter's view of /run/amastan/egress (a read-only directory mount)."""
    d = tmp_path / "run-amastan-egress"
    d.mkdir()
    state = d / "mgmt-egress.json"
    monkeypatch.setenv("SWG_SIEM_EXPORTER", "1")
    monkeypatch.setenv("SWG_MGMT_IP", MGMT)
    monkeypatch.setenv("SWG_MGMT_EGRESS", "on")
    monkeypatch.setenv("SWG_MGMT_EGRESS_SUBNET", SUBNET)
    monkeypatch.setenv("SIEM_MGMT_EGRESS_STATE", str(state))
    return state


def _replace_atomically(path: Path, state: dict) -> None:
    """What the host firewall does: write a temp file in the same directory, then rename over."""
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, path)


def test_a_state_file_replaced_by_an_atomic_rename_is_seen(env, egress_dir: Path) -> None:
    """The exporter opens the path at every send (no open handle, no cached content), so a new
    inode from os.replace is read at once."""
    _replace_atomically(egress_dir, {"state": "ready", "src": MGMT, "iface": "ens3", "subnet": SUBNET})
    inode = egress_dir.stat().st_ino
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is True
    _replace_atomically(
        egress_dir, {"state": "not_ready", "src": MGMT, "subnet": SUBNET, "reason": "subnet_collision:host_route:172.31.4.0/26"}
    )
    assert egress_dir.stat().st_ino != inode, "harness: the rename made a new inode"
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(2)])) is False
    assert env.net.datagram_endpoints == [(FAKE_IP, 514)], "only the send before the rename left"
    assert "subnet_collision" in str(_cfg(env).get("last_error"))


@pytest.mark.parametrize("how", ["missing", "empty", "not_json", "not_utf8", "a_directory", "not_an_object"])
def test_a_missing_or_unreadable_state_file_is_not_ready(env, egress_dir: Path, how: str) -> None:
    if how == "empty":
        egress_dir.write_bytes(b"")
    elif how == "not_json":
        egress_dir.write_text("{ready", encoding="utf-8")
    elif how == "not_utf8":
        egress_dir.write_bytes(b"\xff\xfe\x00state")
    elif how == "a_directory":
        egress_dir.mkdir()
    elif how == "not_an_object":
        egress_dir.write_text(json.dumps(["ready"]), encoding="utf-8")
    gate = siem.egress_gate()
    assert (gate.get("open"), gate.get("state")) == (False, "not_ready"), gate
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    assert env.net.datagram_endpoints == []
    assert "egress_not_ready" in str(_cfg(env).get("last_error"))


# ---------- R4d item 3: the heartbeat and GET publish the EFFECTIVE gate, not the raw file ----------

STATUS_KEY = "swg:siem:exporter:status"


@pytest.mark.parametrize(
    "since,published",
    [("fresh", "degraded"), ("expired", "not_ready"), ("missing", "not_ready"), ("future", "not_ready")],
)
def test_the_heartbeat_publishes_the_effective_gate(env, egress_dir: Path, since: str, published: str) -> None:
    """A degraded file past the 60 s belt (the host check stopped) or with no valid start is
    published as not_ready with the same reason: Health, the page and the inbox then say closed,
    never "still sending" while the exporter refuses."""
    import time as _time

    state = {"state": "degraded", "src": MGMT, "iface": "ens3", "subnet": SUBNET, "reason": "mgmt_nic_down"}
    now = _time.time()
    if since != "missing":
        state["not_ready_since"] = {"fresh": now - 20, "expired": now - 61, "future": now + 3600}[since]
    _replace_atomically(egress_dir, state)
    asyncio.run(siem.write_exporter_heartbeat())
    beat = json.loads(env.redis.kv[STATUS_KEY])
    assert (beat.get("egress_state"), beat.get("reason")) == (published, "mgmt_nic_down"), beat
    if published == "degraded":
        assert abs(float(beat.get("not_ready_since")) - (now - 20)) < 2, beat


def test_get_export_path_is_not_ready_once_the_degraded_belt_has_expired(env, monkeypatch) -> None:
    """GET recomputes the belt from the heartbeat too (it can be 10 s old): no "degraded" past 60 s."""
    import time as _time

    from sidecar.tests.test_w9_1_siem_tls import _get

    _store(env, **UDP)
    env.redis.kv[STATUS_KEY] = json.dumps(
        {"at": _time.time(), "egress_state": "degraded", "reason": "mgmt_nic_down", "not_ready_since": _time.time() - 61,
         "last_error": None}
    )  # fmt: skip
    path = _get(env).get("export_path") or {}
    assert (path.get("state"), path.get("reason")) == ("not_ready", "mgmt_nic_down"), path
    assert "closes_in_sec" not in path, path


# ---------- R4e item 1: without the host firewall (the lab) there is no overlay: held, named ----------


@pytest.mark.parametrize("switch", ["off", "unset"])
def test_without_the_egress_overlay_the_exporter_holds_with_a_named_reason(
    env, in_exporter: Path, monkeypatch, switch: str
) -> None:
    """The mgmt-egress overlay (applied only when the host firewall is installed and its baseline
    verifies) sets SWG_MGMT_EGRESS=on. Without it, even a ready-looking state file sends nothing:
    lab_no_host_firewall, in the error, the heartbeat, Health and the page."""
    if switch == "off":
        monkeypatch.setenv("SWG_MGMT_EGRESS", "off")
    else:
        monkeypatch.delenv("SWG_MGMT_EGRESS", raising=False)
    in_exporter.write_text(json.dumps({"state": "ready", "src": MGMT, "iface": "ens3", "subnet": SUBNET}))
    _store(env, **UDP)
    assert asyncio.run(siem._deliver_siem_events(MagicMock(), [_ev(1)])) is False
    assert env.net.datagram_endpoints == []
    assert "egress_not_ready:lab_no_host_firewall" in str(_cfg(env).get("last_error")), _cfg(env).get("last_error")
    assert _waiting() == 1, "held, not dropped"
    asyncio.run(siem.write_exporter_heartbeat())
    beat = json.loads(env.redis.kv[STATUS_KEY])
    assert (beat.get("egress_state"), beat.get("reason")) == ("not_ready", "lab_no_host_firewall"), beat

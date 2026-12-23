"""W9-1e R3 item 11: Health shows the SIEM export path honestly (component ``siem_export_path``).

Design: docs/design/w9-1-siem-tls.md §13.11. Written before the code: must fail on 6c46734a.

- export off: ``not_configured`` (never red for a box that does not export);
- export on and the exporter heartbeat missing or stale: ``unhealthy`` (``exporter_down``);
- export on and the exporter says the management egress is not ready: ``unhealthy`` (with the reason);
- export on and the egress degraded (R4 item 8: under 60 s of not-ready, still sending):
  ``unhealthy`` with ``egress_degraded:<reason>`` and the seconds left;
- R4d: the row (and the inbox) use the EFFECTIVE gate: a degraded heartbeat past the 60 s belt,
  or with no valid ``not_ready_since``, is ``egress_not_ready:<reason>``, and the inbox fires;
- export on, fresh heartbeat, egress ready: ``healthy``;
- unreadable or malformed status: never ``healthy`` (never green on missing data);
- it never gates ``edge_ready`` (exports are not filtering).
"""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.tests.test_system_health import (
    _patch_datastore,
    _patch_extras,
    _patch_optional_ffs_off,
    _user,
)

CFG_KEY = "swg:integrations:log_export"
STATUS_KEY = "swg:siem:exporter:status"
ON = {"enabled": True, "destination_type": "syslog", "syslog_host": "siem.example", "syslog_port": 6514}


def _status(**kw: Any) -> str:
    return json.dumps({"at": time.time(), "egress_state": "ready", "reason": None, "last_error": None, **kw})


async def _row(fake_redis, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    row = await metrics_mod._siem_export_path_row()
    assert row.get("id") == "siem_export_path"
    return row


@pytest.mark.parametrize("cfg", [None, {"enabled": False}, {"enabled": True, "destination_type": "none"}])
async def test_export_off_is_not_configured(fake_redis, monkeypatch, cfg) -> None:
    if cfg is not None:
        fake_redis.kv[CFG_KEY] = json.dumps(cfg)
    fake_redis.kv[STATUS_KEY] = _status()
    assert (await _row(fake_redis, monkeypatch))["status"] == "not_configured"


@pytest.mark.parametrize("status", [None, "stale"], ids=["no_heartbeat", "stale_heartbeat"])
async def test_exporter_down_is_unhealthy(fake_redis, monkeypatch, status) -> None:
    fake_redis.kv[CFG_KEY] = json.dumps(ON)
    if status == "stale":
        fake_redis.kv[STATUS_KEY] = _status(at=time.time() - 600)
    row = await _row(fake_redis, monkeypatch)
    assert row["status"] == "unhealthy"
    assert row.get("reason") == "exporter_down", row


async def test_egress_not_ready_is_unhealthy_with_the_reason(fake_redis, monkeypatch) -> None:
    fake_redis.kv[CFG_KEY] = json.dumps(ON)
    fake_redis.kv[STATUS_KEY] = _status(egress_state="not_ready", reason="subnet_collision:customer_lan:172.31.4.0/24")
    row = await _row(fake_redis, monkeypatch)
    assert row["status"] == "unhealthy"
    assert row.get("reason") == "egress_not_ready:subnet_collision:customer_lan:172.31.4.0/24", row


async def test_a_degraded_egress_is_never_green_and_says_it_still_sends(fake_redis, monkeypatch) -> None:
    """R4 item 8: ``degraded`` (not ready for under 60 s, still sending) is not healthy. The row
    names the reason and the time left before the path closes."""
    fake_redis.kv[CFG_KEY] = json.dumps(ON)
    fake_redis.kv[STATUS_KEY] = _status(egress_state="degraded", reason="mgmt_nic_down", not_ready_since=time.time() - 20)
    row = await _row(fake_redis, monkeypatch)
    assert row["status"] == "unhealthy", row
    assert row.get("reason") == "egress_degraded:mgmt_nic_down", row
    assert 0 < int(row.get("closes_in_sec") or 0) <= 40, row


@pytest.mark.parametrize("since", ["expired", "missing", "future"])
async def test_a_degraded_heartbeat_past_the_belt_is_not_ready(fake_redis, monkeypatch, since: str) -> None:
    """R4d item 3: the row uses the effective gate. A degraded heartbeat whose not_ready_since is
    60 s old or more (or missing) means the exporter refuses: not_ready, never "still sending"."""
    fake_redis.kv[CFG_KEY] = json.dumps(ON)
    extra = {"expired": {"not_ready_since": time.time() - 61}, "future": {"not_ready_since": time.time() + 3600}}.get(since, {})
    fake_redis.kv[STATUS_KEY] = _status(egress_state="degraded", reason="mgmt_nic_down", **extra)
    row = await _row(fake_redis, monkeypatch)
    assert row["status"] == "unhealthy", row
    assert row.get("reason") == "egress_not_ready:mgmt_nic_down", row
    assert "closes_in_sec" not in row, row


async def test_a_lab_without_the_host_firewall_says_so(fake_redis, monkeypatch) -> None:
    """R4e item 1: no overlay (lab), the exporter holds and names why; Health shows that reason."""
    fake_redis.kv[CFG_KEY] = json.dumps(ON)
    fake_redis.kv[STATUS_KEY] = _status(egress_state="not_ready", reason="lab_no_host_firewall")
    row = await _row(fake_redis, monkeypatch)
    assert row["status"] == "unhealthy", row
    assert row.get("reason") == "egress_not_ready:lab_no_host_firewall", row


async def test_ready_and_fresh_is_healthy(fake_redis, monkeypatch) -> None:
    fake_redis.kv[CFG_KEY] = json.dumps(ON)
    fake_redis.kv[STATUS_KEY] = _status()
    assert (await _row(fake_redis, monkeypatch))["status"] == "healthy"


@pytest.mark.parametrize("bad", ["{not json", json.dumps({"egress_state": "ready"}), json.dumps(["ready"])])
async def test_malformed_status_is_never_green(fake_redis, monkeypatch, bad: str) -> None:
    fake_redis.kv[CFG_KEY] = json.dumps(ON)
    fake_redis.kv[STATUS_KEY] = bad
    row = await _row(fake_redis, monkeypatch)
    assert row["status"] not in ("healthy", "not_configured"), row


async def test_unreadable_status_is_never_green(fake_redis, monkeypatch) -> None:
    fake_redis.kv[CFG_KEY] = json.dumps(ON)

    async def _broken(_key):
        raise ConnectionError("redis down")

    fake_redis.get = _broken
    row = await _row(fake_redis, monkeypatch)
    assert row["status"] not in ("healthy", "not_configured"), row


async def test_system_health_lists_the_export_path_without_gating_the_edge(fake_redis, monkeypatch) -> None:
    class Resp:
        status_code = 200
        text = "ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, *_a, **_k):
            return Resp()

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    _patch_datastore(monkeypatch)
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)
    fake_redis.kv[CFG_KEY] = json.dumps(ON)  # export on, no exporter heartbeat
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    assert "siem_export_path" in by_id, sorted(by_id)
    assert by_id["siem_export_path"]["status"] == "unhealthy"
    assert body["edge_ready"] is True, "the export path never gates the data plane"


# ---------- R4b item 3: the inbox notice fires on not_ready or exporter_down, never on degraded ----------

INBOX_KEY = "siem:export_path"


@pytest.mark.parametrize(
    "cfg,status,fires",
    [
        (ON, {"egress_state": "ready"}, False),
        (ON, {"egress_state": "degraded", "reason": "mgmt_nic_down", "not_ready_since": "fresh"}, False),
        (ON, {"egress_state": "not_ready", "reason": "subnet_collision:customer_lan:172.31.4.0/24"}, True),
        (ON, None, True),  # exporter_down: no heartbeat
        (ON, {"egress_state": "ready", "at": "stale"}, True),  # R4d item 4: exporter_down, heartbeat 600 s old
        # R4d item 3: the effective gate. Past the belt, or with no valid start, degraded is closed.
        (ON, {"egress_state": "degraded", "reason": "mgmt_nic_down", "not_ready_since": "expired"}, True),
        (ON, {"egress_state": "degraded", "reason": "mgmt_nic_down"}, True),
        ({"enabled": False}, None, False),  # export off
    ],
    ids=["ready", "degraded", "not_ready", "exporter_down", "stale_heartbeat", "degraded_expired", "degraded_no_since", "export_off"],
)
async def test_the_inbox_notice_fires_only_when_the_path_is_closed_or_down(
    fake_redis, monkeypatch, cfg: dict, status: dict | None, fires: bool
) -> None:
    """A flap shorter than 60 s (degraded, still sending) shows on Health and the page only. The
    sidecar leader raises ``siem.export_path_not_ready`` from the heartbeat (one place for both
    not_ready and exporter_down, which a stopped exporter cannot raise), and resolves it otherwise."""
    from sidecar.app.notifications import inbox

    fired: list[dict[str, Any]] = []
    resolved: list[str] = []

    async def _fire(key, **kw):
        fired.append({"key": key, **kw})

    async def _resolve(key):
        resolved.append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    fake_redis.kv[CFG_KEY] = json.dumps(cfg)
    if status is not None:
        marks = {"fresh": time.time() - 20, "expired": time.time() - 61}
        if status.get("not_ready_since") in marks:
            status = {**status, "not_ready_since": marks[status["not_ready_since"]]}
        if status.get("at") == "stale":
            status = {**status, "at": time.time() - 600}
        fake_redis.kv[STATUS_KEY] = _status(**status)
    await inbox.sync_siem_export_path()
    ours = [f for f in fired if f.get("name") == "siem.export_path_not_ready"]
    if fires:
        assert len(ours) == 1 and ours[0]["key"] == INBOX_KEY, fired
    else:
        assert ours == [], f"no notice for {status}: {fired}"
        assert INBOX_KEY in resolved, "a ready, degraded or off path clears an earlier notice"

"""W9-5b part 4 round 2 (FINDING W9-AM-NOTIFY-SILENT-DROP): Health row ``alerts_notify_path`` and
inbox notice ``alerts.notify_path_not_ready``. Brief: team/briefs/w9-5b-notify-signal.md, step 0
rulings R1-R8. Written before the code.

Part 4 puts Alertmanager on the management egress where it pages (compose/overlays/
mgmt-egress-alertmanager.yml). While the egress is not ready the host firewall drops what it sends
outside, so a box that pages but has no SIEM export dropped its pages with no signal.

- R1: whether Alertmanager is on the egress here comes from two things read in this process, never
  from the pack or the edition: ``SWG_AM_MGMT_EGRESS`` (the PagerDuty module says ``off``, Alertmanager's
  egress file says ``on``) and whether the PagerDuty volume is in /proc/self/mountinfo. Every row of
  the decision table is pinned here.
- R2: Slack and the webhook are presence flags (``SWG_AM_SLACK_SET`` / ``SWG_AM_WEBHOOK_SET``); every
  webhook is outbound; a flag that is missing or not ``""``/``"1"`` cannot be tied: cannot tell.
- R3: the inbox step runs on any process that sees the inputs; two runners in one tick leave one
  notice and never flap.
- R4: the not-ready wording; R5: cannot tell is unhealthy (``cannot_tell:receivers`` /
  ``cannot_tell:egress``), never gates ``edge_ready``, and the inbox leaves an open notice alone and
  raises none; R7: no volume and no marker (the Lite pack, lab layout lite): no row, and the inbox
  step neither fires nor resolves; R8: no countdown.
- Never Alertmanager's API or its outbound path: the egress state is the host agent's
  ``GET /v1/net/mgmt-egress`` (as directory_sync/reachability.py).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import host_agent_client
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.mail import pagerduty
from sidecar.app.notifications import inbox
from sidecar.tests.test_system_health import (
    _patch_datastore,
    _patch_extras,
    _patch_optional_ffs_off,
    _user,
)
from sidecar.tests.test_w8c_bell import db  # noqa: F401  (fixture: the bell's in-memory Mongo)

NOT_READY_TEXT = (
    "The management egress is closed: alert notices to PagerDuty, Slack or your webhook are held and "
    "retried every 5 minutes; a notice for a problem that clears before the egress reopens is never sent."
)
DEGRADED_TEXT = "The management egress is failing; notices still leave and stop if it does not recover."
NOTICE = "alerts.notify_path_not_ready"
KEY = "alerts:notify_path"
REASON = "the management NIC has no address"
CLOSED = {"ready": False, "state": "not_ready", "reason": REASON}
OPEN = {"ready": True, "state": "ready", "reason": ""}
DEGRADED = {"ready": True, "state": "degraded", "reason": ""}
ROOT_LINE = "36 35 98:0 / / rw,relatime - ext4 /dev/root rw\n"


@pytest.fixture
def np():
    """The module under test, imported per test (before the code exists each test fails on its own)."""
    from sidecar.app.notifications import notify_path

    return notify_path


class Box:
    """One appliance as the sidecar sees it: mountinfo, the marker, the two flags, the PagerDuty files,
    and the host agent's egress answer. Records every host-agent call."""

    def __init__(self, np, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        self.np, self.mp, self.agent_calls = np, monkeypatch, []
        self.key_dir = tmp_path / "alertmanager-pagerduty"
        monkeypatch.setattr(pagerduty, "KEY_DIR", self.key_dir)
        self.egress: Any = CLOSED
        monkeypatch.setattr(host_agent_client, "host_agent_request", self._agent)
        self.set(mounted=True, marker="on", slack="", webhook="")

    async def _agent(self, method: str, path: str, json: Any = None, *, timeout: float | None = None):
        self.agent_calls.append((method, path, timeout))
        if isinstance(self.egress, BaseException):
            raise self.egress
        return self.egress

    def set(self, *, mounted: Any = True, marker: str | None = "on", slack: str | None = "", webhook: str | None = "") -> Box:
        line = f"1203 1180 0:52 /volumes/x/_data {pagerduty.KEY_DIR} rw,relatime - ext4 /dev/vda1 rw\n"

        def _read() -> str:
            if mounted == "error":
                raise PermissionError("mountinfo")
            return ROOT_LINE + (line if mounted else "")

        self.mp.setattr(self.np, "_read_mountinfo", _read)
        for name, value in (("SWG_AM_MGMT_EGRESS", marker), ("SWG_AM_SLACK_SET", slack), ("SWG_AM_WEBHOOK_SET", webhook)):
            if value is None:
                self.mp.delenv(name, raising=False)
            else:
                self.mp.setenv(name, value)
        return self

    def unreadable(self, name: str) -> Box:
        """``name`` in the key folder raises PermissionError when the sidecar stats or reads it."""
        real_stat, real_read = self.np._stat, self.np._read_bytes
        target = self.key_dir / name

        def _stat(path):
            if Path(path) == target:
                raise PermissionError(str(path))
            return real_stat(path)

        def _read(path):
            if Path(path) == target:
                raise PermissionError(str(path))
            return real_read(path)

        self.mp.setattr(self.np, "_stat", _stat)
        self.mp.setattr(self.np, "_read_bytes", _read)
        return self

    def pd(self, key: str | None = "A" * 32, region: str | bytes | None = None) -> Box:
        self.key_dir.mkdir(parents=True, exist_ok=True)
        if key is not None:
            (self.key_dir / "routing.key").write_text(key, encoding="ascii")
        if region is not None:
            data = region if isinstance(region, bytes) else region.encode()
            (self.key_dir / "region").write_bytes(data)
        return self


@pytest.fixture
def box(np, monkeypatch, tmp_path) -> Box:
    return Box(np, monkeypatch, tmp_path)


async def _rows() -> list[dict[str, Any]]:
    rows = await metrics_mod._alerts_notify_path_rows()
    assert isinstance(rows, list)
    for row in rows:
        assert row.get("id") == "alerts_notify_path" and row.get("name") == "Alert notices path", row
    return rows


async def _row() -> dict[str, Any]:
    rows = await _rows()
    assert len(rows) == 1, rows
    return rows[0]


@pytest.fixture
def notices(monkeypatch) -> dict[str, list]:
    """The inbox writes, recorded (the unit tests that do not need the in-memory Mongo)."""
    seen: dict[str, list] = {"fired": [], "resolved": []}

    async def _fire(key, **kw):
        seen["fired"].append({"key": key, **kw})

    async def _resolve(key):
        seen["resolved"].append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    return seen


# ---------- R1: the decision table (volume in mountinfo x marker) ----------


@pytest.mark.parametrize(
    "mounted,marker,want",
    [
        (True, "on", ("unhealthy", f"egress_not_ready:{REASON}")),  # on the egress: judged
        (True, "off", ("not_configured", "egress_not_used")),  # the module, not the overlay: default route
        (True, None, ("unhealthy", "cannot_tell:egress")),  # an old module file or image
        (True, "yes", ("unhealthy", "cannot_tell:egress")),
        (True, "", ("unhealthy", "cannot_tell:egress")),
        (False, None, None),  # no module: Alertmanager cannot be on the egress (Lite pack, lab lite)
        (False, "on", ("unhealthy", "cannot_tell:egress")),  # contradiction
        (False, "off", ("unhealthy", "cannot_tell:egress")),
        ("error", "on", ("unhealthy", "cannot_tell:egress")),  # mountinfo unreadable
        ("error", None, ("unhealthy", "cannot_tell:egress")),
    ],
    ids=["on", "off", "marker_missing", "marker_other", "marker_empty", "lite", "no_volume_on",
         "no_volume_off", "mountinfo_error_on", "mountinfo_error_none"],
)
async def test_the_membership_table(box, mounted, marker, want) -> None:
    box.set(mounted=mounted, marker=marker).pd()
    rows = await _rows()
    if want is None:
        assert rows == [], "no volume and no marker: no row"
        assert box.agent_calls == []
        return
    (row,) = rows
    assert (row["status"], row.get("reason")) == want, row
    if want[1] in ("egress_not_used",) or want[1].startswith("cannot_tell"):
        assert box.agent_calls == [], "membership decides before the host agent is asked"


async def test_off_says_notices_take_the_default_route(box) -> None:
    box.set(marker="off").pd()
    row = await _row()
    assert row["status"] == "not_configured"
    assert "default route" in row["detail"], row


# ---------- the brief's tests ----------


async def test_it_fires_with_no_siem_export_configured(box, notices, fake_redis, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)  # no swg:integrations:log_export
    box.pd()
    row = await _row()
    assert row["status"] == "unhealthy"
    assert row["reason"] == f"egress_not_ready:{REASON}"
    assert row["detail"] == NOT_READY_TEXT
    assert row.get("receiver") == "pagerduty"
    assert box.agent_calls == [("GET", "/v1/net/mgmt-egress", 3.0)]
    assert await inbox.sync_alerts_notify_path() is True
    (fired,) = notices["fired"]
    assert fired["key"] == KEY and fired["name"] == NOTICE and fired["severity"] == "warning", fired
    assert NOT_READY_TEXT in fired["summary"] and REASON in fired["summary"], fired
    assert notices["resolved"] == []


async def test_no_outbound_receiver_is_not_configured(box, notices) -> None:
    """Only direct-chat (the mail engine on the compose network) is left: no outbound receiver."""
    box.set(slack="", webhook="")
    row = await _row()
    assert (row["status"], row["reason"]) == ("not_configured", "no_outbound_receiver"), row
    assert box.agent_calls == [], "nothing outbound: the egress is not asked"
    assert await inbox.sync_alerts_notify_path() is True
    assert notices["fired"] == [] and notices["resolved"] == [KEY]


@pytest.mark.parametrize(
    "setup,receiver",
    [
        (lambda b: b.pd(), "pagerduty"),
        (lambda b: b.pd(region="eu"), "pagerduty"),
        (lambda b: b.pd(region="us\n"), "pagerduty"),
        (lambda b: b.set(slack="1"), "slack"),
        (lambda b: b.set(webhook="1"), "webhook"),  # R2: every webhook is outbound
        (lambda b: b.set(slack="1", webhook="1"), "slack"),  # the render's order
        (lambda b: b.pd().set(slack="1", webhook="1"), "pagerduty"),
        (lambda b: b.pd(region="mars").set(webhook="1"), "webhook"),  # a bad region turns PagerDuty off
        (lambda b: b.pd(key="").set(slack="1"), "slack"),  # an empty key is not PagerDuty
    ],
    ids=["pd_us_default", "pd_eu", "pd_us_newline", "slack", "webhook", "slack_before_webhook",
         "pd_first", "pd_bad_region_falls_through", "pd_empty_key"],
)
async def test_each_outside_receiver_counts_in_the_render_order(box, setup, receiver) -> None:
    setup(box)
    row = await _row()
    assert row["status"] == "unhealthy" and row.get("receiver") == receiver, row


@pytest.mark.parametrize("region", ["mars", "US", " us", b"\xff\xfe"], ids=["unknown", "upper", "space", "bytes"])
async def test_a_region_the_render_refuses_leaves_no_pagerduty(box, region) -> None:
    box.pd(region=region)
    row = await _row()
    assert (row["status"], row["reason"]) == ("not_configured", "no_outbound_receiver"), row


async def test_it_resolves_on_ready(box, notices) -> None:
    box.pd()
    box.egress = OPEN
    row = await _row()
    assert row["status"] == "healthy" and row["detail"] == "Alert notices leave by the management address.", row
    assert await inbox.sync_alerts_notify_path() is True
    assert notices["fired"] == [] and notices["resolved"] == [KEY]


async def test_degraded_gives_the_degraded_wording_and_no_countdown(box, notices) -> None:
    box.pd()
    box.egress = DEGRADED
    row = await _row()
    assert row["status"] == "unhealthy"
    assert row["reason"] == "egress_degraded:unknown", row
    assert row["detail"] == DEGRADED_TEXT
    assert "closes_in_sec" not in row, "R8: the host agent gives no start time, so no countdown"
    assert await inbox.sync_alerts_notify_path() is True
    assert notices["fired"] == [], "degraded still sends: no notice"
    assert notices["resolved"] == [KEY]


@pytest.mark.parametrize(
    "setup",
    [
        lambda b: b.pd().set(slack=None),  # the flag is not in the env: cannot be tied
        lambda b: b.pd().set(webhook=None),
        lambda b: b.pd().set(slack="yes"),
        lambda b: b.pd().set(webhook="0"),
        lambda b: b.pd(region="eu").unreadable("region"),  # a region file the sidecar cannot read
        lambda b: b.pd().unreadable("routing.key"),
        lambda b: (b.key_dir.parent.mkdir(parents=True, exist_ok=True), b.key_dir.write_text("not a dir")),
    ],
    ids=["slack_missing", "webhook_missing", "slack_other", "webhook_other", "region_unreadable",
         "key_unreadable", "key_dir_not_a_dir"],
)
async def test_the_receiver_set_cannot_be_read(box, notices, setup) -> None:
    setup(box)
    row = await _row()
    assert (row["status"], row["reason"]) == ("unhealthy", "cannot_tell:receivers"), row
    assert row["status"] not in ("healthy", "not_configured")
    assert "cannot tell" in row["detail"], row
    assert box.agent_calls == []
    assert await inbox.sync_alerts_notify_path() is False, "the bell shows the check as not answered"
    assert notices["fired"] == [] and notices["resolved"] == [], "cannot tell: an open notice is left alone"


@pytest.mark.parametrize(
    "answer",
    [
        httpx.ConnectError("agent socket"),
        httpx.ReadTimeout("agent slow"),
        ValueError("bad JSON"),
        OSError("no socket"),
        {"ready": None, "state": "unknown", "reason": "the management egress state is not written"},
        {"ready": None, "state": "unknown", "reason": "the management egress state cannot be read"},
        ["not", "an", "object"],
        {"ready": False, "state": "ready", "reason": ""},  # contradicts itself
        {"ready": True, "state": "not_ready", "reason": REASON},
        {"ready": True, "state": "half_open"},
        {},
    ],
    ids=["connect", "timeout", "bad_json", "os_error", "not_written", "unreadable", "list",
         "ready_but_false", "not_ready_but_true", "unknown_state", "empty"],
)
async def test_the_egress_state_cannot_be_read(box, notices, answer) -> None:
    box.pd()
    box.egress = answer
    row = await _row()
    assert (row["status"], row["reason"]) == ("unhealthy", "cannot_tell:egress"), row
    assert "cannot tell" in row["detail"], row
    assert await inbox.sync_alerts_notify_path() is False
    assert notices["fired"] == [] and notices["resolved"] == []


async def test_cannot_tell_leaves_an_open_notice_as_it_is(box, db) -> None:  # noqa: F811
    """R5 with the real inbox: a notice opened while closed stays open (not resolved, not re-raised)."""
    box.pd()
    assert await inbox.sync_alerts_notify_path() is True
    before = dict(inbox._coll().by_id(KEY))
    assert before["state"] == inbox.OPEN and before["count"] == 1
    box.egress = httpx.ConnectError("agent gone")
    assert await inbox.sync_alerts_notify_path() is False
    after = inbox._coll().by_id(KEY)
    assert after["state"] == inbox.OPEN and after["count"] == 1
    assert after["last_seen"] == before["last_seen"], "cannot tell raises nothing: not even a touch"


# ---------- R5: never gates edge_ready ----------


@pytest.mark.parametrize("answer", [CLOSED, ValueError("bad JSON")], ids=["not_ready", "cannot_tell"])
async def test_system_health_lists_the_row_without_gating_the_edge(box, fake_redis, monkeypatch, answer) -> None:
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
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    box.pd()
    box.egress = answer
    body = await metrics_mod.dashboard_system_health(_user())
    by_id = {c["id"]: c for c in body["components"]}
    assert by_id["alerts_notify_path"]["status"] == "unhealthy", by_id.get("alerts_notify_path")
    assert body["edge_ready"] is True, "alert notices never gate the data plane"


# ---------- R7: no volume and no marker (the Lite pack, lab layout lite) ----------


async def test_no_volume_and_no_marker_has_no_row_and_the_inbox_step_does_nothing(box, notices, db, fake_redis, monkeypatch) -> None:  # noqa: F811
    box.set(mounted=False, marker=None, slack=None, webhook=None)
    assert box.np.applies() is False
    assert await box.np.view() is None
    assert await _rows() == []

    async def _never() -> bool:
        raise AssertionError("the step ran where Alertmanager cannot be on the egress")

    monkeypatch.setattr(inbox, "sync_alerts_notify_path", _never)
    await inbox._sync_alerts_notify_path_step()
    assert notices["fired"] == [] and notices["resolved"] == []
    _when, unchecked = await inbox.sync_status()
    assert "alerts_notify_path" not in {u["id"] for u in unchecked}, "the bell does not list a check that does not apply"
    assert box.agent_calls == []


async def test_where_it_applies_the_bell_lists_the_check(box, db) -> None:  # noqa: F811
    box.pd()
    _when, unchecked = await inbox.sync_status()
    assert "alerts_notify_path" in {u["id"] for u in unchecked}, "never ran yet: said so"
    await inbox._sync_alerts_notify_path_step()
    _when, unchecked = await inbox.sync_status()
    assert "alerts_notify_path" not in {u["id"] for u in unchecked}
    box.egress = ValueError("bad JSON")
    await inbox._sync_alerts_notify_path_step()
    _when, unchecked = await inbox.sync_status()
    failed = {u["id"]: u["reason"] for u in unchecked}
    assert failed.get("alerts_notify_path") == "failed", "cannot tell: the bell says the check did not answer"


# ---------- R3: any process that sees the inputs; two runners never flap ----------


async def test_two_runners_in_one_tick_leave_one_notice_and_never_flap(box, db) -> None:  # noqa: F811
    box.pd()
    for _tick in range(3):
        await asyncio.gather(inbox._sync_alerts_notify_path_step(), inbox._sync_alerts_notify_path_step())
        assert [d["_id"] for d in inbox._coll().docs] == [KEY], "one notice, never two"
        doc = inbox._coll().by_id(KEY)
        assert doc["state"] == inbox.OPEN and doc["count"] == 1, doc
    box.egress = OPEN
    for _tick in range(3):
        await asyncio.gather(inbox._sync_alerts_notify_path_step(), inbox._sync_alerts_notify_path_step())
        doc = inbox._coll().by_id(KEY)
        assert doc["state"] == inbox.RESOLVED and doc["count"] == 1, doc


async def test_the_loop_runs_it_off_the_leader_where_the_inputs_are_seen(box, db, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(database_mod, "background_leader", False)
    # An app lifespan earlier in the suite leaves shutdown_event set (main.py lifespan finally):
    # the loop would return before its first tick. As test_w9_1e_audit_checkpoint_export.py.
    monkeypatch.setattr(database_mod, "shutdown_event", None)
    ran: list[str] = []
    ticks = {"n": 0}

    async def _sleep(_s):
        ticks["n"] += 1
        if ticks["n"] > 1:
            raise StopAsyncIteration

    async def _am(_client, _url):
        ran.append("alertmanager")
        return 1

    async def _producers():
        ran.append("producers")
        return {}

    class _CM:
        async def __aenter__(self):
            return None

        async def __aexit__(self, *a):
            return None

    monkeypatch.setattr(inbox, "_alertmanager_sync_sleep", _sleep)
    monkeypatch.setattr(inbox, "_alertmanager_url_for_sync", lambda: "http://am")
    monkeypatch.setattr(inbox, "_alertmanager_http_client", lambda **_k: _CM())
    monkeypatch.setattr(inbox, "sync_alertmanager", _am)
    monkeypatch.setattr(inbox, "sync_producers", _producers)
    box.pd()
    with pytest.raises(StopAsyncIteration):
        await inbox.background_alertmanager_sync_task()
    assert ran == ["alertmanager"], "off the leader: no leader producers"
    doc = inbox._coll().by_id(KEY)
    assert doc is not None and doc["state"] == inbox.OPEN and doc["name"] == NOTICE, doc


async def test_a_failing_step_never_stops_the_leader_checks(box, db, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(database_mod, "background_leader", True)
    # An app lifespan earlier in the suite leaves shutdown_event set (main.py lifespan finally):
    # the loop would return before its first tick. As test_w9_1e_audit_checkpoint_export.py.
    monkeypatch.setattr(database_mod, "shutdown_event", None)
    ran: list[str] = []
    ticks = {"n": 0}

    async def _sleep(_s):
        ticks["n"] += 1
        if ticks["n"] > 1:
            raise StopAsyncIteration

    async def _am(_client, _url):
        return 1

    async def _producers():
        ran.append("producers")
        return {}

    async def _boom() -> bool:
        raise RuntimeError("step bug")

    class _CM:
        async def __aenter__(self):
            return None

        async def __aexit__(self, *a):
            return None

    monkeypatch.setattr(inbox, "_alertmanager_sync_sleep", _sleep)
    monkeypatch.setattr(inbox, "_alertmanager_url_for_sync", lambda: "http://am")
    monkeypatch.setattr(inbox, "_alertmanager_http_client", lambda **_k: _CM())
    monkeypatch.setattr(inbox, "sync_alertmanager", _am)
    monkeypatch.setattr(inbox, "sync_producers", _producers)
    monkeypatch.setattr(inbox, "sync_alerts_notify_path", _boom)
    box.pd()
    with pytest.raises(StopAsyncIteration):
        await inbox.background_alertmanager_sync_task()
    assert ran == ["producers"]
    _when, unchecked = await inbox.sync_status()
    assert {u["id"]: u["reason"] for u in unchecked}.get("alerts_notify_path") == "failed"


# ---------- never Alertmanager ----------


async def test_it_never_asks_alertmanager(box, monkeypatch) -> None:
    def _no_http(*_a, **_k):
        raise AssertionError("no HTTP client may be opened: the host agent is the only source")

    async def _no_status():
        raise AssertionError("pagerduty.status() asks Alertmanager")

    monkeypatch.setattr(httpx, "AsyncClient", _no_http)
    monkeypatch.setattr(pagerduty, "status", _no_status)
    box.pd().set(slack="1", webhook="1")
    row = await _row()
    assert row["status"] == "unhealthy"
    src = Path(box.np.__file__).read_text(encoding="utf-8")
    for banned in ("_alertmanager_url", "api/v2", ":9093", "ALERTMANAGER_URL"):
        assert banned not in src, f"notify_path names {banned}"


def test_the_row_helpers_sit_at_the_end_of_metrics_api() -> None:
    """The admin-ui role-view cites into metrics_api.py do not move (brief: keep line cites stable)."""
    src = Path(metrics_mod.__file__).read_text(encoding="utf-8").splitlines()
    at = next(i for i, line in enumerate(src) if line.startswith("async def _alerts_notify_path_rows"))
    om = next(i for i, line in enumerate(src) if line.startswith("async def _own_monitoring_row"))
    assert at > om, "the new helper is appended after the last helper"


def test_the_volume_target_is_the_pagerduty_key_dir(np) -> None:
    assert str(pagerduty.KEY_DIR) == "/var/lib/swg/alertmanager-pagerduty"
    assert np.volume_target() == str(pagerduty.KEY_DIR)


def test_the_notice_has_guidance() -> None:
    title, todo = inbox.GUIDANCE[NOTICE]
    assert title and "management" in todo.lower()
    assert inbox.CHECK_LABELS["alerts_notify_path"] == "Alert notices path"


def test_mountinfo_parse_finds_only_the_exact_target(np, monkeypatch) -> None:
    target = str(pagerduty.KEY_DIR)
    monkeypatch.setattr(np, "_read_mountinfo", lambda: f"garbage\n\n1 2 0:1 / {target}-old rw - ext4 x rw\n")
    assert np._volume_mounted() is False
    monkeypatch.setattr(np, "_read_mountinfo", lambda: f"1 2 0:1 / {target}/sub rw - ext4 x rw\n")
    assert np._volume_mounted() is False
    monkeypatch.setattr(np, "_read_mountinfo", lambda: f"1 2 0:1 /volumes/x/_data {target} rw - ext4 x rw\n")
    assert np._volume_mounted() is True

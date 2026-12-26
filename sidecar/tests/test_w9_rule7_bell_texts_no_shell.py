"""W9 rule 7 notices: the customer step rule (FINDING W9-HOLD-STEPS-NO-SHELL, applied to every customer text).

A shipped box gives the customer no shell. What the three rule 7 bells tell a customer (title, summary, what
to do) is an Admin UI action, the tty1 console menu, or a restart: no docker, systemctl or journalctl, no
"stack", and no bare /admin/ API path. Detail for support may follow the hold-bell's support label only.
Same word list as test_w9_goblin_hold_bell._SHELL_WORDS, plus the API path.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import database as database_mod
from sidecar.app import metrics_api, metrics_push
from sidecar.app.notifications import inbox, producers
from sidecar.app.notifications.catalog import GOBLIN_HOLD_SUPPORT_LABEL
from sidecar.tests.test_notifications_inbox import FakeColl

_SHELL_WORDS = re.compile(r"docker|systemctl|journalctl|\bstack\b|\bpile\b", re.I)
_API_PATH = re.compile(r"/admin/")


def _assert_customer_text(text: str) -> None:
    customer = text.split(GOBLIN_HOLD_SUPPORT_LABEL, 1)[0]
    assert not _SHELL_WORDS.search(customer), f"a customer text names a shell command or the stack: {customer}"
    assert not _API_PATH.search(customer), f"a customer text names an API path outside the support label: {customer}"


@pytest.mark.parametrize("name", ["siem.delivery_failing", "metrics.push_failing"])
def test_the_guidance_is_a_customer_step(name: str) -> None:
    title, todo = inbox.GUIDANCE[name]
    _assert_customer_text(title)
    _assert_customer_text(todo)
    assert "clears by itself" in todo


def test_the_metrics_push_guidance_says_what_to_check_and_who_to_ask() -> None:
    todo = inbox.GUIDANCE["metrics.push_failing"][1]
    assert "gap" in todo
    want = "check that the endpoint is up, reachable from the appliance and still accepts its token and CA"
    assert want.lower() in todo.lower()
    assert "contact Amastan support" in todo


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


def _row_texts(row: dict) -> list[str]:
    return [row["title"], row["summary"], row["what_to_do"]]


@pytest.mark.asyncio
async def test_the_rbi_unreadable_hold_row(coll, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.rbi import goblin_hold

    hold = tmp_path / "session-bridge-hold.json"
    hold.write_bytes(b"{")
    monkeypatch.setattr(goblin_hold, "HOLD_FILE", str(hold))
    monkeypatch.setattr(metrics_api, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "hop_images")))
    monkeypatch.setattr(inbox, "_module_present", lambda mod: True)
    await producers.sync_rbi_unavailable()
    row = coll.docs["evt:rbi.unavailable"]
    assert row["summary"] == producers.RBI_HOLD_UNREADABLE_SUMMARY
    _assert_customer_text(row["summary"])


@pytest.mark.asyncio
async def test_the_siem_delivery_row(coll, fake_redis, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    fake_redis.kv["swg:integrations:log_export"] = json.dumps(
        {"enabled": True, "destination_type": "webhook", "circuit_state": "open", "circuit_opened_at": None}
    )
    await producers.sync_siem_delivery_failing()
    for text in _row_texts(coll.docs["siem:delivery_failing"]):
        _assert_customer_text(text)


@pytest.mark.asyncio
async def test_the_metrics_push_row(coll, monkeypatch: pytest.MonkeyPatch) -> None:
    status = {"destinations": [{"name": "corp-a", "delivery": {"state": "failing", "last_sent_at": 1.0}}]}
    monkeypatch.setattr(metrics_push, "push_status", AsyncMock(return_value=status))
    await producers.sync_metrics_push_failing()
    for text in _row_texts(coll.docs["metrics:push_failing"]):
        _assert_customer_text(text)


# ---------- CTO ruling OPEN 1: the remote browser rows (RbiHopUnreachable, rbi.unavailable) ----------
# Their what-to-do said "Check the Goblin hop container.": not a customer step. No customer step is proven
# for a hop outage, so the customer reads the support line; any hop check comes after the support label.
_HOP_WORDS = re.compile(r"docker|systemctl|journalctl|\bstack\b|\bpile\b|container", re.I)
SUPPORT_LINE = "contact Amastan support (on Community, the community portal)"


def _assert_hop_customer_text(text: str) -> None:
    customer = text.split(GOBLIN_HOLD_SUPPORT_LABEL, 1)[0]
    assert not _HOP_WORDS.search(customer), f"a customer text names a shell command or a container: {customer}"
    assert not _API_PATH.search(customer), f"a customer text names an API path outside the support label: {customer}"


@pytest.mark.parametrize("name", ["RbiHopUnreachable", "rbi.unavailable"])
def test_the_remote_browser_guidance_is_a_customer_step(name: str) -> None:
    title, todo = inbox.GUIDANCE[name]
    _assert_hop_customer_text(title)
    _assert_hop_customer_text(todo)
    assert SUPPORT_LINE in todo.split(GOBLIN_HOLD_SUPPORT_LABEL, 1)[0]


@pytest.mark.asyncio
async def test_the_hop_alert_row(coll, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.rbi import goblin_hold

    monkeypatch.setattr(goblin_hold, "HOLD_FILE", str(tmp_path / "no-hold.json"))
    await inbox.upsert_firing("am:hop", source="alertmanager", name="RbiHopUnreachable", severity="warning")
    for text in _row_texts(coll.docs["am:hop"]):
        _assert_hop_customer_text(text)


@pytest.mark.asyncio
@pytest.mark.parametrize("hold", ["absent", "unusable"])
async def test_the_rbi_unavailable_rows_without_a_valid_hold(coll, tmp_path: Path, monkeypatch, hold: str) -> None:
    from sidecar.app.rbi import goblin_hold

    path = tmp_path / "session-bridge-hold.json"
    if hold == "unusable":
        path.write_bytes(b"{")
    monkeypatch.setattr(goblin_hold, "HOLD_FILE", str(path))
    monkeypatch.setattr(
        metrics_api, "_system_health_probe_goblin_hop", AsyncMock(return_value=("unhealthy", 1.0, "hop_unavailable"))
    )
    monkeypatch.setattr(inbox, "_module_present", lambda mod: True)
    await producers.sync_rbi_unavailable()
    for text in _row_texts(coll.docs["evt:rbi.unavailable"]):
        _assert_hop_customer_text(text)

"""W9 rule 7 notices part 4 (b) (ops readiness r1.1.0 row 3): the two delivery-path bells are System.

``siem.export_path_not_ready`` and ``alerts.notify_path_not_ready`` say the management egress is closed, so
SIEM export, PagerDuty / Slack / webhook notices, chat and relay mail cannot leave. They had no category
entry and fell to ``security`` (warning severity): an admin could set that category to a digest or off, and
quiet hours held it. In ``system`` they are immediate for every admin, locked, and ignore quiet hours.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sidecar.app.notifications import dispatch, inbox, preferences

NAMES = ("siem.export_path_not_ready", "alerts.notify_path_not_ready")


@pytest.mark.parametrize("name", NAMES)
def test_the_delivery_path_bells_are_system(name: str) -> None:
    assert preferences.category_for(name, "warning") == "system"


@pytest.mark.parametrize("name", NAMES)
def test_they_are_mailed_in_quiet_hours_and_with_security_off(name: str) -> None:
    now = datetime(2026, 12, 25, 23, 0, tzinfo=UTC)
    prefs = preferences.normalize(
        {
            "email": "ana@example.com",
            "categories": {"security": {"frequency": "off"}},
            "quiet_hours": {"enabled": True, "start": "20:00", "end": "07:00"},
        }
    )
    item = {
        "id": f"k:{name}", "name": name, "severity": "warning", "state": inbox.OPEN, "count": 1,
        "title": inbox.guidance(name)[0], "opened_at": now - timedelta(minutes=1),
        "category": preferences.category_for(name, "warning"),
    }
    mails, _ = dispatch.plan("ana", prefs, {"created_at": now - timedelta(hours=1)}, [item], now, UTC)
    assert [m["idempotency_key"] for m in mails] == [f"imm:ana:k:{name}:1"]

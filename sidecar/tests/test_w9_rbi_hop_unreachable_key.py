"""OPS READINESS CHECK r1.1.0: the bell key of the RBI hop alert is its alert name.

The rule is ``RbiHopUnreachable`` (monitoring/prometheus/alert-rules.yml and the customer rules pack);
the inbox guidance and category keys said "Goblin hopUnreachable" since 5ef210d77 (a mass rename), so the
alert's bell row got the generic text and the default category.
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import pytest

from sidecar.app.notifications import inbox, preferences
from sidecar.tests.test_notifications_inbox import FakeColl

ROOT = Path(__file__).resolve().parents[2]
RULE_FILES = (
    ROOT / "monitoring/prometheus/alert-rules.yml",
    ROOT / "monitoring/integrations/prometheus-rules/amastan-rules.yml",
)
# Not alert rules: drills that the QA scripts post (verify-alert-delivery.sh, verify-notification-email.sh).
_DRILLS = {"SwgAlertDeliveryDrill", "SwgNotifyEmailDrill"}


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


def _alert_names() -> set[str]:
    names: set[str] = set()
    for path in (ROOT / "monitoring").rglob("*.y*ml"):
        names.update(re.findall(r"^\s*-?\s*alert:\s*['\"]?([A-Za-z0-9_]+)", path.read_text(encoding="utf-8"), re.M))
    return names


def test_the_rule_files_name_the_alert_rbi_hop_unreachable() -> None:
    for path in RULE_FILES:
        assert re.search(r"(?m)^\s*-\s*alert:\s*RbiHopUnreachable\s*$", path.read_text(encoding="utf-8")), path


@pytest.mark.asyncio
async def test_an_alertmanager_rbi_hop_unreachable_gets_its_guidance_and_the_system_category(coll: FakeColl) -> None:
    firing = [
        {
            "fingerprint": "hop1",
            "labels": {"alertname": "RbiHopUnreachable", "severity": "warning"},
            "annotations": {"summary": "Goblin RBI hop unreachable"},
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/alerts"
        return httpx.Response(200, json=firing)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await inbox.sync_alertmanager(client, "http://am") == 1
    row = coll.docs["am:hop1"]
    assert row["title"] == "Remote browser unavailable"
    assert row["what_to_do"] == (
        "Sites set to 'open safely' cannot open. If this does not clear, contact Amastan support (on Community, "
        "the community portal). For Amastan support (support access, console menu 4): check the Goblin hop "
        "containers (goblin-control, goblin-proxy, goblin-runner, goblin-turn) and GET /admin/rbi/status."
    )
    assert row["category"] == "system"
    assert preferences.category_for("RbiHopUnreachable", "warning") == "system"


def test_no_bell_key_has_the_rename_damage() -> None:
    """Every CamelCase key is an alert name of the rule files (or a QA drill); no key holds a space."""
    alerts = _alert_names()
    keys = set(inbox.GUIDANCE) | set(preferences._NAME_CATEGORY)
    assert not [k for k in keys if " " in k], "a bell key holds a space (rename damage)"
    camel = {k for k in keys if re.fullmatch(r"[A-Z][A-Za-z0-9]+", k)}
    assert sorted(camel - alerts - _DRILLS) == []

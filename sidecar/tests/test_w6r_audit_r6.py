"""W6-R round 6 (CTO read of round 5): key_missing and other_key never promise that support puts back or
restores a key. No break-glass support action can edit secrets; the key has to be back in the stack .env.
"""

from __future__ import annotations

import re
from pathlib import Path

from sidecar.app.notifications import inbox

ROOT = Path(__file__).resolve().parents[2]

KEY_MISSING = (
    "Rows signed with the original key cannot be checked until that key is back in the stack .env. In a dev or "
    "lab checkout, put it back there and restart; on an appliance, contact Amastan support. A restart adds a new "
    "key, and rows signed with the old one then stay unverifiable."
)
OTHER_KEY = (
    "This appliance's key is not the one that signed the trail. Rows signed with the original key cannot be "
    "checked until it is back in the stack .env: in a dev or lab checkout, put it back there and restart; on an "
    "appliance, contact Amastan support."
)
SUPPORT_ACTION = re.compile(
    r"support (must|can|will) (replace|put|restore)|(ask|contact|tell) support to (replace|put|restore)", re.I
)


def test_inbox_key_missing_guidance_exact() -> None:
    assert inbox.audit_trail_guidance("key_missing")[1] == KEY_MISSING


def test_inbox_other_key_guidance_exact() -> None:
    assert inbox.audit_trail_guidance("other_key")[1] == OTHER_KEY


def test_no_inbox_guidance_names_a_support_action_on_the_key() -> None:
    offenders = [name for name, (_t, todo) in inbox.GUIDANCE.items() if SUPPORT_ACTION.search(todo)]
    assert offenders == [], offenders


def test_inbox_cites_in_admin_ui_still_point_at_the_list_return() -> None:
    """admin-ui role-views cite the list_items return in inbox.py; the text edits keep that cite true.

    The line comes from the noc.alerts fixture (apiResponseFixtures.js), not a number pinned here, so another
    branch that moves the line only has to update the cite."""
    fixtures = (ROOT / "admin-ui" / "src" / "features" / "role-views" / "apiResponseFixtures.js").read_text(
        encoding="utf-8"
    )
    m = re.search(r"responseCite: 'sidecar/app/notifications/inbox\.py:(\d+)'", fixtures)
    assert m, "noc.alerts responseCite into inbox.py not found"
    lines = (ROOT / "sidecar" / "app" / "notifications" / "inbox.py").read_text(encoding="utf-8").splitlines()
    assert lines[int(m.group(1)) - 1].strip() == 'return {"items": items, "counts": counts, "available": True}'

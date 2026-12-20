"""W2-G re-review 3: the enrolment pre-check and the Redis-down limiter (CTO fixes).

- the limiter's table of addresses is bounded;
- a hostname from an unauthenticated body cannot start a second log line;
- the pre-check refuses exactly what ``enroll_device`` refuses for a code without a tenant.
"""

from __future__ import annotations

import logging
from datetime import timedelta

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.pilot import store as pilot_store
from sidecar.app.util.timezone import utc_now


class _Codes:
    def __init__(self, doc):
        self.doc = doc

    async def find_one(self, query):
        return dict(self.doc) if self.doc is not None else None


@pytest.fixture(autouse=True)
def _clean_limiter():
    pilot_store._reset_in_process_enroll_limiter_for_tests()
    yield
    pilot_store._reset_in_process_enroll_limiter_for_tests()


@pytest.mark.asyncio
async def test_in_process_limiter_table_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "PILOT_ENROLL_RATE_LIMIT_PER_HOUR", 5)
    monkeypatch.setattr(database_mod, "redis_client", None)
    monkeypatch.setattr(pilot_store, "_IN_PROCESS_ENROLL_MAX_ADDRESSES", 50)
    for i in range(50):
        await pilot_store.enforce_enroll_rate_limit(f"10.213.1.{i}")
    assert len(pilot_store._in_process_enroll_hits) == 50
    # A flood of new addresses within the hour is refused and adds nothing.
    for i in range(200):
        with pytest.raises(PermissionError, match="rate limit"):
            await pilot_store.enforce_enroll_rate_limit(f"10.213.2.{i}")
    assert len(pilot_store._in_process_enroll_hits) == 50
    # An address already in the table keeps its own limit.
    await pilot_store.enforce_enroll_rate_limit("10.213.1.0")


@pytest.mark.asyncio
async def test_in_process_limiter_forgets_addresses_after_the_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "PILOT_ENROLL_RATE_LIMIT_PER_HOUR", 5)
    monkeypatch.setattr(database_mod, "redis_client", None)
    monkeypatch.setattr(pilot_store, "_IN_PROCESS_ENROLL_MAX_ADDRESSES", 10)
    clock = {"now": 1000.0}
    monkeypatch.setattr(pilot_store.time, "monotonic", lambda: clock["now"])
    for i in range(10):
        await pilot_store.enforce_enroll_rate_limit(f"10.213.3.{i}")
    clock["now"] += 3601.0
    await pilot_store.enforce_enroll_rate_limit("10.213.4.1")
    assert list(pilot_store._in_process_enroll_hits) == ["10.213.4.1"]


def test_rejected_enrol_hostname_cannot_forge_a_log_line(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger=pilot_store.logger.name):
        pilot_store.record_enroll_auth_failure(
            reason="invalid or expired enrollment code",
            hostname="evil\nCRITICAL forged=1\r\x1b[31m",
        )
    # W6-R (ruling L3141): a refused code now leaves one admin-trail row, so the line no longer says
    # "before trail"; it still names the refusal and cannot forge a second line.
    lines = [r.getMessage() for r in caplog.records if "pilot enroll code refused" in r.getMessage()]
    assert len(lines) == 1
    assert "\n" not in lines[0] and "\r" not in lines[0] and "\x1b" not in lines[0]
    assert "evil" in lines[0]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code_tenant", "request_tenant", "accepted"),
    [
        ("global", "global", True),
        ("global", "acme", True),
        ("acme", "acme", True),
        ("acme", "other", False),
        (None, "global", False),  # enroll_device refuses a code without a tenant; so does the pre-check
        (None, "acme", False),
    ],
)
async def test_precheck_agrees_with_enroll_device_on_the_tenant_rule(
    monkeypatch: pytest.MonkeyPatch, code_tenant, request_tenant, accepted
) -> None:
    doc = {
        "code_hash": "x",
        "revoked": False,
        "uses": 0,
        "max_uses": 1,
        "expires_at": utc_now() + timedelta(hours=1),
        "tenant_id": code_tenant,
    }
    monkeypatch.setattr(pilot_store, "_codes_coll", lambda: _Codes(doc))
    # The rule enroll_device applies after consuming the code (store.py, enroll_device).
    assert (doc.get("tenant_id") in (request_tenant, "global")) is accepted
    if accepted:
        await pilot_store.assert_enrollment_code_usable("code-12345", request_tenant)
    else:
        with pytest.raises(ValueError, match="tenant mismatch"):
            await pilot_store.assert_enrollment_code_usable("code-12345", request_tenant)

"""W3-S2 / F-112: every DLP admin write route leaves a signed trail entry (route walk).

Extends W2-G's inventory to the remaining DLP routers named in the finding: custom rules,
events/cases, exceptions, queue seed, and partner ingest. Policy/fingerprints stay covered by
``test_audit_writes_inventory``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from unittest.mock import AsyncMock

import pytest
from fastapi import Request

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.routes import dlp as dlp_rules
from sidecar.app.routes import dlp_events
from sidecar.app.routes import dlp_partner
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.tests.test_audit_writes_inventory import _api_routes

SOURCE = "203.0.113.17"
ACTOR = "dlp-admin"
PRINCIPAL = Identity(tenant_id="global", user_id=ACTOR, claims={}, roles=["superadmin"])
SECRETS = ("RAW-REGEX-secret", "PARTNER-TOKEN-secret")
_CASE_EVENT_ID = "000000000000000000000001"


def _endpoints() -> dict[tuple[str, str], Callable[..., Awaitable[Any]]]:
    out: dict[tuple[str, str], Callable[..., Awaitable[Any]]] = {}
    for path, methods, endpoint in _api_routes(app_main.app):
        for m in methods:
            out[(m, path)] = endpoint
    return out


def _request() -> Request:
    return Request({"type": "http", "headers": [], "client": (SOURCE, 50123)})


@dataclass
class Case:
    method: str
    path: str
    action: str
    kwargs: Callable[[], dict[str, Any]]
    names: dict[str, Any]
    setup: Callable[[pytest.MonkeyPatch], None] = lambda _mp: None
    actor: str = ACTOR
    extra: dict[str, Any] = field(default_factory=dict)


def _setup_create_rule(mp: pytest.MonkeyPatch) -> None:
    mp.setattr(
        dlp_rules,
        "create_rule",
        AsyncMock(
            return_value={
                "id": "rule-1",
                "name": "PCI card",
                "regex_pattern": r"\d{16}",
                "risk_level": "high",
            }
        ),
    )
    mp.setattr(dlp_rules, "validate_regex_pattern", lambda _p: None)


def _setup_update_rule(mp: pytest.MonkeyPatch) -> None:
    mp.setattr(
        dlp_rules,
        "update_rule",
        AsyncMock(return_value={"id": "rule-1", "name": "PCI card v2", "is_active": True}),
    )
    mp.setattr(dlp_rules, "validate_regex_pattern", lambda _p: None)


def _setup_delete_rule(mp: pytest.MonkeyPatch) -> None:
    mp.setattr(dlp_rules, "delete_rule", AsyncMock(return_value=True))


def _setup_seed(mp: pytest.MonkeyPatch) -> None:
    from sidecar.app.dlp import cases as dlp_cases

    mp.setattr(dlp_cases, "queue_enabled", lambda: True)
    mp.setattr(dlp_cases, "queue_status_payload", lambda: {"enabled": True})
    mp.setattr(
        dlp_cases,
        "upsert_case",
        AsyncMock(return_value={"case_status": "open", "correlation_id": "pr20-seed-x"}),
    )
    mp.setattr(dlp_cases, "serialize_case", lambda doc, **_k: dict(doc or {}))

    class _Ins:
        inserted_id = "seed-event-1"

    class _Events:
        async def insert_one(self, _doc: dict) -> _Ins:
            return _Ins()

    mp.setattr(database_mod, "dlp_events_collection", _Events())
    mp.setattr(database_mod, "dlp_cases_collection", object())


def _setup_case_patch(mp: pytest.MonkeyPatch) -> None:
    from bson import ObjectId
    from sidecar.app.dlp import cases as dlp_cases

    oid = ObjectId()
    doc = {
        "_id": oid,
        "tenant_id": "global",
        "correlation_id": "corr-case-1",
        "scan_path": "tap_stream",
        "risk_action": "alert",
    }

    class _Events:
        async def find_one(self, _q: dict) -> dict:
            return dict(doc)

    mp.setattr(database_mod, "dlp_events_collection", _Events())
    mp.setattr(database_mod, "dlp_cases_collection", object())
    mp.setattr(
        dlp_cases,
        "upsert_case",
        AsyncMock(
            return_value={
                "case_status": "closed",
                "correlation_id": "corr-case-1",
                "honesty": {},
                "claims": {},
            }
        ),
    )
    mp.setattr(
        dlp_cases,
        "serialize_case",
        lambda d, **_k: {
            **(d or {}),
            "honesty": {},
            "claims": {},
        },
    )
    global _CASE_EVENT_ID
    _CASE_EVENT_ID = str(oid)


def _setup_exception_create(mp: pytest.MonkeyPatch) -> None:
    from sidecar.app.dlp import exceptions as dlp_exc

    mp.setattr(
        dlp_exc,
        "create_exception",
        AsyncMock(
            return_value={
                "id": "exc-1",
                "indicator": "user:alice",
                "rule_id": "rule-1",
                "reason": "lab test",
            }
        ),
    )


def _setup_exception_delete(mp: pytest.MonkeyPatch) -> None:
    from sidecar.app.dlp import exceptions as dlp_exc

    mp.setattr(dlp_exc, "deactivate_exception", AsyncMock(return_value=True))


def _setup_partner(mp: pytest.MonkeyPatch) -> None:
    mp.setattr(dlp_partner, "get_active_lic_id", AsyncMock(return_value="open-core"))
    mp.setattr(
        dlp_partner,
        "settle_dlp_event",
        AsyncMock(return_value={"id": "partner-1"}),
    )


CASES: list[Case] = [
    Case(
        "POST",
        "/api/v1/admin/dlp/rules",
        "dlp_rule_create",
        lambda: {
            "body": dlp_rules.CustomRuleBody(
                name="PCI card", regex_pattern=r"\d{16}", risk_level="high"
            ),
            "_lic": None,
        },
        {"name": "PCI card", "rule_id": "rule-1"},
        _setup_create_rule,
    ),
    Case(
        "PUT",
        "/api/v1/admin/dlp/rules/{rule_id}",
        "dlp_rule_update",
        lambda: {
            "rule_id": "rule-1",
            "body": dlp_rules.CustomRulePatchBody(name="PCI card v2"),
            "_lic": None,
        },
        {"rule_id": "rule-1", "name": "PCI card v2"},
        _setup_update_rule,
    ),
    Case(
        "DELETE",
        "/api/v1/admin/dlp/rules/{rule_id}",
        "dlp_rule_delete",
        lambda: {"rule_id": "rule-1", "_lic": None},
        {"rule_id": "rule-1"},
        _setup_delete_rule,
    ),
    Case(
        "POST",
        "/api/v1/admin/dlp/queue/seed",
        "dlp_queue_seed",
        lambda: {
            "body": dlp_events.QueueSeedBody(
                user_id="pr20-seed-user",
                triggered_rule="pr20.queue.seed",
                dest_host="seed.pr20.lab",
                notes="lab seed",
            ),
            "_lic": None,
        },
        {"triggered_rule": "pr20.queue.seed", "dest_host": "seed.pr20.lab"},
        _setup_seed,
    ),
    Case(
        "PATCH",
        "/api/v1/admin/dlp/events/{event_id}/case",
        "dlp_case_update",
        lambda: {
            "event_id": _CASE_EVENT_ID,
            "body": dlp_events.CasePatchBody(case_status="closed", notes="done"),
            "all_tenants": False,
            "_lic": None,
        },
        {"correlation_id": "corr-case-1", "case_status": "closed"},
        _setup_case_patch,
    ),
    Case(
        "POST",
        "/api/v1/admin/dlp/exceptions",
        "dlp_exception_create",
        lambda: {
            "body": dlp_events.ExceptionBody(
                indicator="user:alice", rule_id="rule-1", reason="lab test"
            ),
            "_lic": None,
        },
        {"indicator": "user:alice", "rule_id": "rule-1", "exception_id": "exc-1"},
        _setup_exception_create,
    ),
    Case(
        "DELETE",
        "/api/v1/admin/dlp/exceptions/{exception_id}",
        "dlp_exception_delete",
        lambda: {"exception_id": "exc-1", "_lic": None},
        {"exception_id": "exc-1"},
        _setup_exception_delete,
    ),
    Case(
        "POST",
        "/api/v1/admin/dlp/partner/events",
        "dlp_partner_events_ingest",
        lambda: {
            "body": dlp_partner.PartnerBatch(
                events=[
                    dlp_partner.PartnerEvent(
                        source="crowdstrike",
                        user_id="alice",
                        path="C:\\Users\\alice\\board-deck.pdf",
                        dest_class="usb",
                        dest_label="USB-KEY",
                    )
                ]
            ),
            "_lic": None,
        },
        {"accepted": 1, "source": "crowdstrike"},
        _setup_partner,
    ),
]

# Mutating DLP admin routes that change nothing an auditor needs.
NOT_A_CHANGE = {
    ("POST", "/api/v1/admin/dlp/classify"): "data-plane classify; not a console setting change",
    ("POST", "/api/v1/admin/dlp/classify-preview"): "read-only preview",
}

# F-112 prefixes (rules, events/cases, exceptions, queue seed, partner) — policy/fp already in W2-G.
F112_PREFIXES = (
    "/api/v1/admin/dlp/rules",
    "/api/v1/admin/dlp/events",
    "/api/v1/admin/dlp/exceptions",
    "/api/v1/admin/dlp/queue/seed",
    "/api/v1/admin/dlp/partner",
)


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch) -> MemColl:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    return coll


def test_the_walk_finds_every_listed_dlp_route() -> None:
    found = _endpoints()
    missing = [(c.method, c.path) for c in CASES if (c.method, c.path) not in found]
    assert missing == []


def _route_in_f112_scope(method: str, path: str) -> bool:
    if method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return False
    return any(path.startswith(prefix) for prefix in F112_PREFIXES)


def test_every_mutating_f112_route_is_audited_or_not_a_change() -> None:
    audited = {(c.method, c.path) for c in CASES}
    unlisted = sorted(
        (m, p)
        for (m, p) in _endpoints()
        if _route_in_f112_scope(m, p) and (m, p) not in audited and (m, p) not in NOT_A_CHANGE
    )
    assert unlisted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=[f"{c.method} {c.path}" for c in CASES])
async def test_dlp_route_writes_exactly_one_trail_row(
    case: Case, trail: MemColl, monkeypatch: pytest.MonkeyPatch
) -> None:
    endpoint = _endpoints()[(case.method, case.path)]
    case.setup(monkeypatch)
    kwargs = case.kwargs()
    params = endpoint.__code__.co_varnames[: endpoint.__code__.co_argcount]
    if "principal" in params:
        kwargs["principal"] = PRINCIPAL
    if "request" in params:
        kwargs["request"] = _request()
    await endpoint(**kwargs)

    assert len(trail.rows) == 2, f"expected started+completed, got {len(trail.rows)}: {trail.rows}"
    assert trail.rows[0]["action"] == case.action == trail.rows[1]["action"]
    assert trail.rows[0]["details"]["state"] == "started"
    assert trail.rows[1]["details"]["state"] == "completed"
    row = trail.rows[1]
    assert row["user_id"] == case.actor
    assert row["tenant_id"] == "global"
    assert row["details"]["source_ip"] == SOURCE
    for key, want in case.names.items():
        assert row["details"].get(key) == want, (key, row["details"])
    flat = repr(row)
    leaked = [s for s in SECRETS if s in flat]
    assert leaked == [], f"secret in trail row: {leaked}"

"""W2-G / F-033, F-100: every security-relevant change in these routers writes exactly one trail row.

The routes are found by walking the app (as the W1-E inventory does), then each endpoint is called
with its stores stubbed. Each row names what changed (domains, hosts, accounts, file names; never a
secret) and carries the source address. A new mutating route in these routers fails the guard until
it is audited here or listed as not a change.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Awaitable, Callable
from unittest.mock import AsyncMock

import pytest
from bson import ObjectId
from fastapi import FastAPI, Request, UploadFile
from fastapi.routing import APIRoute

from sidecar.app import certificates as certs_mod
from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.async_runtime import write_gzip_json_backup
from sidecar.app.auth import Identity
from sidecar.app.categories import service as category_service
from sidecar.app.correlation import routes as case_routes
from sidecar.app.integrations import email_emitter as email_emitter_mod
from sidecar.app.integrations import routes as integ_mod
from sidecar.app.pilot import admin_routes as pilot_admin
from sidecar.app.pilot import routes as pilot_routes
from sidecar.app.routes import categories as categories_routes
from sidecar.app.routes import dlp_policy_admin as dlp_mod
from sidecar.app.routes import shadow_it as shadow_routes
from sidecar.app import backup_api, logs_api
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.tests.test_correlation_m2 import _FakeCasesColl
from sidecar.tests.test_restore_atomic import BACKUP_POLICIES, COUNTS, RestoreRedis

SOURCE = "203.0.113.7"
ACTOR = "qaproof"
PRINCIPAL = Identity(tenant_id="global", user_id=ACTOR, claims={}, roles=["superadmin"])
SECRETS = ("RAWCODE-secret-123", "DEVICE-TOKEN-secret", "SECRET-PATH", "SECRET-TOKEN", "EMITTER-SECRET")
BACKUP_NAME = "swg-backup-20261130T081000Z-qaproof.json.gz"
LOG_SERVICE = "swg-project-sidecar-a-1"


def _api_routes(app: FastAPI):
    """(path, methods, endpoint) for every API route, through included routers (see W1-E's inventory)."""
    for route in app.routes:
        if isinstance(route, APIRoute):
            yield route.path, set(route.methods or ()), route.endpoint
        elif hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                if isinstance(ctx.original_route, APIRoute):
                    yield ctx.path, set(ctx.methods or ()), ctx.original_route.endpoint


def _endpoints() -> dict[tuple[str, str], Callable[..., Awaitable[Any]]]:
    out: dict[tuple[str, str], Callable[..., Awaitable[Any]]] = {}
    for path, methods, endpoint in _api_routes(app_main.app):
        for m in methods:
            out[(m, path)] = endpoint
    return out


def _request() -> Request:
    return Request({"type": "http", "headers": [], "client": (SOURCE, 50123)})


class _Codes(MemColl):
    pass


@dataclass
class Case:
    method: str
    path: str
    action: str
    kwargs: Callable[[], dict[str, Any]]
    names: dict[str, Any]
    setup: Callable[[pytest.MonkeyPatch, Path], None] = lambda _mp, _tmp: None
    actor: str = ACTOR
    extra: dict[str, Any] = field(default_factory=dict)


def _stub(mp: pytest.MonkeyPatch, target: Any, name: str, value: Any) -> None:
    mp.setattr(target, name, AsyncMock(return_value=value))


def _endpoint_lookup(mp: pytest.MonkeyPatch) -> None:
    hosts = {"d-1": "qa-scripted-pc-01", "d-2": "qa-scripted-pc-02"}

    async def get_endpoint(*, device_id: str, tenant_id: str) -> dict | None:
        return {"device_id": device_id, "hostname": hosts.get(device_id, "pc"), "tenant_id": tenant_id}

    mp.setattr(pilot_admin.store, "get_endpoint", get_endpoint)


def _setup_create_code(mp, _tmp) -> None:
    _stub(mp, pilot_admin.store, "create_enrollment_code", (
        "RAWCODE-secret-123",
        {"code_id": "c-1", "expires_at": datetime(2026, 11, 30, 9, tzinfo=timezone.utc), "max_uses": 3},
    ))


def _setup_revoke_code(mp, _tmp) -> None:
    _stub(mp, pilot_admin.store, "revoke_enrollment_code", True)


def _setup_bulk_delete(mp, _tmp) -> None:
    _endpoint_lookup(mp)
    _stub(mp, pilot_admin.store, "delete_devices", 2)


def _setup_delete(mp, _tmp) -> None:
    _endpoint_lookup(mp)
    _stub(mp, pilot_admin.store, "delete_device", True)


def _setup_revoke(mp, _tmp) -> None:
    _endpoint_lookup(mp)
    _stub(mp, pilot_admin.store, "revoke_device", True)


def _setup_enroll(mp, _tmp) -> None:
    mp.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    mp.setattr(pilot_routes.store, "enforce_enroll_rate_limit", AsyncMock())
    mp.setattr(pilot_routes.store, "assert_enrollment_code_usable", AsyncMock())
    _stub(mp, pilot_routes.store, "enroll_device", {
        "device_id": "dev-9", "hostname": "qa-scripted-pc-01", "os": "windows",
        "enrollment_code_id": "c-1", "token_gen": 0,
    })
    mp.setattr(pilot_routes, "issue_pilot_device_token", lambda **_k: "DEVICE-TOKEN-secret")
    codes = _Codes()
    codes.rows.append({"_id": 1, "code_id": "c-1", "created_by": "it-admin-karim", "code_hash": "h"})
    mp.setattr(database_mod, "authenticated_collection",
               lambda name: codes if name == pilot_routes.store.CODES_COLLECTION else None)


def _setup_rotator(mp, _tmp) -> None:
    _stub(mp, certs_mod, "_rotator_post", (200, {"status": "ok"}))


def _setup_log_export(mp, _tmp) -> None:
    async def save(payload: dict) -> dict:
        return dict(payload)

    mp.setattr(integ_mod, "save_log_export_config", save)


def _setup_dlp_policy(mp, _tmp) -> None:
    async def save(tenant_id: str, patch: dict) -> dict:
        return {"tenant_id": tenant_id, **patch}

    mp.setattr(dlp_mod.policy_mod, "save_policy", save)


def _setup_fp_add(mp, _tmp) -> None:
    _stub(mp, dlp_mod.fp_mod, "add_fingerprint", {"id": "fp-1", "name": "Q3 board deck"})


def _setup_fp_delete(mp, _tmp) -> None:
    _stub(mp, dlp_mod.fp_mod, "delete_fingerprint", True)


def _setup_email_accept(mp, _tmp) -> None:
    _stub(mp, email_emitter_mod, "accept_source", {"status": "accepted", "token": "EMITTER-SECRET-new"})


def _setup_email_clear(mp, _tmp) -> None:
    _stub(mp, email_emitter_mod, "clear_source", {"status": "cleared"})


def _setup_backup(mp, tmp: Path) -> None:
    mp.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp))
    mp.setattr(database_mod, "redis_client", RestoreRedis())
    mp.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    mp.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)

    class _Meta:
        async def insert_one(self, doc: dict) -> None:
            return None

    mp.setattr(database_mod, "backups_meta_collection", _Meta())
    write_gzip_json_backup(tmp / BACKUP_NAME, {
        "version": 1, "redis_policies": BACKUP_POLICIES, "manifest": {"redis_policies": COUNTS},
    })


def _backup_upload_bytes() -> bytes:
    """Valid configuration backup bytes for POST /api/backup/upload inventory case."""
    payload: dict[str, Any] = {
        "version": 1,
        "redis_policies": BACKUP_POLICIES,
        "manifest": {"redis_policies": COUNTS},
    }
    backup_api.attach_backup_integrity(payload)
    return gzip.compress(json.dumps(payload, default=str).encode("utf-8"), compresslevel=6)


def _setup_backup_upload(mp, tmp: Path) -> None:
    """Same stubs as restore/create; destination must not already exist (upload writes it)."""
    _setup_backup(mp, tmp)
    existing = tmp / BACKUP_NAME
    if existing.is_file():
        existing.unlink()


def _setup_backup_verify(mp, tmp: Path) -> None:
    """On-disk backup with integrity so POST /api/backup/verify succeeds and writes its audit row."""
    _setup_backup(mp, tmp)
    payload: dict[str, Any] = {
        "version": 1,
        "redis_policies": BACKUP_POLICIES,
        "manifest": {"redis_policies": COUNTS},
    }
    backup_api.attach_backup_integrity(payload)
    write_gzip_json_backup(tmp / BACKUP_NAME, payload)


def _backup_upload_kwargs() -> dict[str, Any]:
    raw = _backup_upload_bytes()
    return {"file": UploadFile(file=BytesIO(raw), filename=BACKUP_NAME, size=len(raw))}


def _setup_logs(mp, _tmp) -> None:
    mp.setattr(config_mod, "LOG_SERVICE_ALLOWLIST", [LOG_SERVICE])

    class _Acks:
        async def insert_one(self, doc: dict) -> Any:
            return type("Ins", (), {"inserted_id": "ack-1"})()

    mp.setattr(database_mod, "acknowledged_logs_collection", _Acks())


def _setup_loki(mp, tmp) -> None:
    _setup_logs(mp, tmp)

    class _Resp:
        status_code = 200
        content = b'{"delete_request_id":"del-1"}'
        text = ""

        def json(self) -> dict:
            return {"delete_request_id": "del-1"}

    class _Client:
        async def post(self, *_a: Any, **_k: Any) -> _Resp:
            return _Resp()

    mp.setattr(classifier_mod, "http_client", _Client())


# W10 A18, A39, A37: category changes, cloud-app accept-risk and actions, case status changes.
CATEGORY_SITES = ["bet365.com", "pokerstars.com", "unibet.com", "betway.com", "888casino.com", "williamhill.com"]
CASE_OID = "65a1b2c3d4e5f60718293a4b"


def _setup_category_add(mp, _tmp) -> None:
    _stub(mp, category_service, "add_domains_to_category", {"added": 6, "category": "gambling", "total": 6})


def _setup_category_clear(mp, _tmp) -> None:
    _stub(mp, category_service, "list_categories", [{"id": "gambling", "name": "Gambling", "domain_count": 6}])
    _stub(mp, category_service, "list_category_domains", sorted(CATEGORY_SITES)[:5])
    _stub(mp, category_service, "clear_category", {"category": "gambling", "removed_domains": 6})


def _setup_shadow(mp, _tmp) -> None:
    mp.setattr(config_mod, "FF_SHADOW_IT_POLISH", True)
    mp.setattr(database_mod, "redis_client", FakeRedis())


def _setup_case(mp, _tmp) -> None:
    coll = _FakeCasesColl()
    coll.docs.append({"_id": ObjectId(CASE_OID), "tenant_id": "global", "status": "open"})
    mp.setattr(database_mod, "investigation_cases_collection", coll)


CASES: list[Case] = [
    Case("POST", "/admin/endpoints/enrollment-codes", "enrollment_code_create",
         lambda: {"body": pilot_admin.EnrollmentCodeBody(ttl_minutes=60, max_uses=3)},
         {"code_id": "c-1", "max_uses": 3, "ttl_minutes": 60}, _setup_create_code),
    Case("DELETE", "/admin/endpoints/enrollment-codes/{code_id}", "enrollment_code_revoke",
         lambda: {"code_id": "c-1"}, {"code_id": "c-1"}, _setup_revoke_code),
    Case("POST", "/admin/endpoints/delete", "endpoint_delete",
         lambda: {"body": pilot_admin.BulkDeleteBody(device_ids=["d-1", "d-2"])},
         {"device_ids": ["d-1", "d-2"], "hostnames": ["qa-scripted-pc-01", "qa-scripted-pc-02"], "deleted": 2},
         _setup_bulk_delete),
    Case("DELETE", "/admin/endpoints/{device_id}", "endpoint_delete",
         lambda: {"device_id": "d-1"}, {"device_ids": ["d-1"], "hostnames": ["qa-scripted-pc-01"]}, _setup_delete),
    Case("POST", "/admin/endpoints/{device_id}/revoke", "endpoint_revoke",
         lambda: {"device_id": "d-2"}, {"device_id": "d-2", "hostname": "qa-scripted-pc-02"}, _setup_revoke),
    Case("POST", "/pilot/enroll", "endpoint_enroll",
         lambda: {"body": pilot_routes.EnrollBody(code="RAWCODE-secret-123", hostname="qa-scripted-pc-01", os="windows")},
         {"device_id": "dev-9", "hostname": "qa-scripted-pc-01", "enrollment_code_id": "c-1"},
         _setup_enroll, actor="it-admin-karim"),
    Case("POST", "/admin/certificates/ca/rotate/start", "ca_rotation_start",
         lambda: {"body": certs_mod.CaStageBody(common_name="Amastan Lab CA 2027")},
         {"common_name": "Amastan Lab CA 2027"}, _setup_rotator),
    Case("POST", "/admin/certificates/ca/rotate/confirm", "ca_rotation_confirm",
         lambda: {"body": certs_mod.ConfirmBody(confirm=True)}, {}, _setup_rotator),
    Case("POST", "/admin/certificates/ca/rotate/abort", "ca_rotation_abort", lambda: {}, {}, _setup_rotator),
    Case("POST", "/admin/certificates/leaf/rotate", "leaf_certificate_rotate",
         lambda: {"body": certs_mod.LeafRotateBody(dns_sans=["admin.lab.example"])},
         {"dns_sans": ["admin.lab.example"]}, _setup_rotator),
    Case("PUT", "/admin/integrations/log-export", "siem_destination_set",
         lambda: {"body": integ_mod.LogExportBody(
             enabled=True, destination_type="webhook",
             webhook_url="https://siem.example.net/hook/SECRET-PATH?token=SECRET-TOKEN")},
         {"enabled": True, "destination_type": "webhook", "webhook_host": "siem.example.net"}, _setup_log_export),
    Case("POST", "/admin/integrations/email/accept", "email_source_accept",
         lambda: {"body": integ_mod.EmailEmitterAcceptBody(source_label="m365-relay", token="EMITTER-SECRET-given")},
         {"source_label": "m365-relay"}, _setup_email_accept),
    Case("POST", "/admin/integrations/email/clear", "email_source_clear", lambda: {}, {}, _setup_email_clear),
    Case("PUT", "/api/v1/admin/dlp/policy", "dlp_policy_update",
         lambda: {"body": dlp_mod.PolicyPatch(company_markers=["ACME-CONFIDENTIAL"]), "_lic": None},
         {"fields": ["company_markers"]}, _setup_dlp_policy),
    Case("POST", "/api/v1/admin/dlp/fingerprints", "dlp_fingerprint_add",
         lambda: {"body": dlp_mod.FingerprintBody(file_hash="ab" * 32, name="Q3 board deck"), "_lic": None},
         {"name": "Q3 board deck", "sensitivity_class": "Confidential"}, _setup_fp_add),
    Case("DELETE", "/api/v1/admin/dlp/fingerprints/{fingerprint_id}", "dlp_fingerprint_delete",
         lambda: {"fingerprint_id": "fp-1", "_lic": None}, {"fingerprint_id": "fp-1"}, _setup_fp_delete),
    Case("POST", "/api/backup/create", "backup_create", lambda: {}, {"tenant_id": "global"}, _setup_backup),
    Case("GET", "/api/backup/download/{filename}", "backup_download",
         lambda: {"filename": BACKUP_NAME}, {"filename": BACKUP_NAME}, _setup_backup),
    Case("POST", "/api/backup/upload", "backup_upload",
         _backup_upload_kwargs, {"filename": BACKUP_NAME}, _setup_backup_upload),
    Case("POST", "/api/backup/verify", "backup_verify",
         lambda: {"body": backup_api.VerifyBody(filename=BACKUP_NAME)},
         {"filename": BACKUP_NAME, "ok": True}, _setup_backup_verify),
    Case("POST", "/api/backup/restore", "backup_restore",
         lambda: {"body": backup_api.RestoreBody(filename=BACKUP_NAME, confirm=True)},
         {"filename": BACKUP_NAME, "counts": COUNTS, "tenant_id": "global"}, _setup_backup),
    Case("POST", "/api/logs/acknowledge", "logs_mark_reviewed",
         lambda: {"body": logs_api.LogAcknowledgeBody(
             service=LOG_SERVICE, start_time="2026-11-30T08:00:00Z", end_time="2026-11-30T09:00:00Z")},
         {"service": LOG_SERVICE, "start_time": "2026-11-30T08:00:00+00:00"}, _setup_logs),
    Case("POST", "/api/logs/delete", "logs_delete_request",
         lambda: {"body": logs_api.LogDeleteBody(
             service=LOG_SERVICE, start_time="2026-11-30T08:00:00Z", end_time="2026-11-30T09:00:00Z")},
         {"service": LOG_SERVICE}, _setup_loki),
    Case("POST", "/api/logs/loki/purge", "loki_purge",
         lambda: {"body": logs_api.LokiPurgeBody(hours=1)}, {"hours": 1}, _setup_loki),
    Case("POST", "/admin/categories/{cat_id}/domains", "category_domains_add",
         lambda: {"cat_id": "Gambling", "body": categories_routes.CategoryDomainsBody(domains=CATEGORY_SITES),
                  "_lic": None},
         {"category": "gambling", "domain_count": 6, "domains_sample": sorted(CATEGORY_SITES)[:5], "added": 6},
         _setup_category_add),
    Case("DELETE", "/admin/categories/{cat_id}", "category_clear",
         lambda: {"cat_id": "gambling", "_lic": None},
         {"category": "gambling", "domain_count": 6, "domains_sample": sorted(CATEGORY_SITES)[:5]},
         _setup_category_clear),
    Case("POST", "/admin/shadow-it/accept", "shadow_it_accept_risk",
         lambda: {"body": shadow_routes.AcceptRiskBody(host="dropbox.com", reason="Finance shares files"),
                  "_lic": None},
         {"host": "dropbox.com", "template": "accept_risk", "reason": "Finance shares files"}, _setup_shadow),
    Case("POST", "/admin/shadow-it/action", "shadow_it_action",
         lambda: {"body": shadow_routes.ActionBody(host="dropbox.com", action="block", reason="Not approved")},
         {"host": "dropbox.com", "action": "block", "reason": "Not approved"}, _setup_shadow),
    Case("PATCH", "/api/v1/cases/{case_id}", "case_status_change",
         lambda: {"case_id": CASE_OID,
                  "body": case_routes.CasePatchBody(status="false_positive", reason="Known test PC")},
         {"case_id": CASE_OID, "from_status": "open", "to_status": "false_positive", "reason": "Known test PC"},
         _setup_case),
]

# Mutating routes in these routers that change nothing an auditor needs (reads, previews, a test send),
# or device telemetry on /pilot/* (only enrolment is an admin-trail event).
NOT_A_CHANGE = {
    ("POST", "/admin/integrations/log-export/test"): "sends sample events; changes no setting (a 2xx only resumes paused sending)",
    ("POST", "/admin/integrations/diagnostics/support-bundle"): "download of platform metadata only",
    ("POST", "/api/v1/admin/dlp/classify-preview"): "read-only preview",
    ("POST", "/admin/categories/sync"): "rebuilds the gateway snapshot from the stored categories; changes no category",
}
# W10: the case PATCH is in CASES, but /api/v1/cases is not a prefix here: the same router holds the SOAR
# case action (webhooks/inbound.py writes its own row; soar is out of W10 scope) and the lab seed.
AUDITED_ROUTERS = (
    "/admin/endpoints", "/admin/certificates", "/admin/integrations", "/api/backup", "/api/logs",
    "/admin/categories", "/admin/shadow-it",
)
# W2-G owns ``dlp_policy_admin.py`` only: policy and fingerprints, not rules/events/partner routers.
AUDITED_DLP_PREFIXES = ("/api/v1/admin/dlp/policy", "/api/v1/admin/dlp/fingerprints")


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch) -> MemColl:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    return coll


def test_the_walk_finds_every_listed_route() -> None:
    found = _endpoints()
    missing = [(c.method, c.path) for c in CASES if (c.method, c.path) not in found]
    assert missing == []


def _route_in_audit_scope(method: str, path: str) -> bool:
    if method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return False
    if path.startswith(AUDITED_ROUTERS):
        return True
    return any(path.startswith(prefix) for prefix in AUDITED_DLP_PREFIXES)


def test_every_mutating_route_in_these_routers_is_audited_or_not_a_change() -> None:
    audited = {(c.method, c.path) for c in CASES}
    unlisted = sorted(
        (m, p) for (m, p) in _endpoints()
        if _route_in_audit_scope(m, p) and (m, p) not in audited and (m, p) not in NOT_A_CHANGE
    )
    assert unlisted == []


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=[f"{c.method} {c.path}" for c in CASES])
async def test_route_writes_exactly_one_trail_row(case: Case, trail: MemColl, monkeypatch, tmp_path) -> None:
    endpoint = _endpoints()[(case.method, case.path)]
    case.setup(monkeypatch, tmp_path)
    kwargs = case.kwargs()
    params = endpoint.__code__.co_varnames[: endpoint.__code__.co_argcount]
    if "principal" in params:
        kwargs["principal"] = PRINCIPAL
    kwargs["request"] = _request()
    await endpoint(**kwargs)

    assert len(trail.rows) == 2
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

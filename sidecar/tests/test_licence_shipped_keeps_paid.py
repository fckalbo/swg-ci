"""OPS-05 (broken hunt 2026-12-21): on a Community box the shipped Community Standard token was
activated again at every sidecar start and replaced a paid licence the admin had activated in
Settings > Licence. Seats and paid modules were lost at the next reboot or update, without a word.

Round 2 (CTO decision): an expired or invalid paid licence on a Community box never leaves the box
below the free tier it shipped with. Settings > Licence keeps saying EXPIRED / INVALID with a
warning; the box runs with the shipped Community pack's limits and features (not Community Lite);
the paid licence stays stored, so renewing it restores the paid features.

These tests use the real start-up path (``ensure_license_from_env``), the real licence manager,
store and signature check, with a throw-away vendor key, a fake Redis and a temporary licence file.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.licensing import bootstrap, identity, verify
from sidecar.app.licensing import routes as license_routes
from sidecar.app.licensing import store as license_store
from sidecar.app.licensing.entitlements import (
    COMMUNITY_LITE_FEATURES,
    COMMUNITY_STANDARD_FEATURES,
    effective_enabled_features,
    effective_max_endpoints,
    effective_max_users,
)
from sidecar.app.licensing.manager import LicenseManager
from sidecar.app.licensing.schema import Feature, LicensePayload, LicenseStatus
from sidecar.tests.conftest import FakeRedis

BOX_ID = "dep-this-box"


class _Box:
    deployment_id = BOX_ID
    private_pem = ""
    public_pem = ""
    created_at = 0


def _claims(**over: object) -> dict:
    now = int(time.time())
    base = {
        "lic_id": "lic-x",
        "deployment_id": BOX_ID,
        "customer_name": "Test",
        "tenant_id": "global",
        "issued_at": now - 3600,
        "expires_at": now + 86400 * 365,
        "max_users": 25,
        "enabled_features": ["category_blocking"],
        "jti": "jti-x",
    }
    base.update(over)
    return base


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    private = Ed25519PrivateKey.generate()
    priv = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    pub = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    pub_path = tmp_path / "vendor_ed25519.pub"
    pub_path.write_text(pub, encoding="utf-8")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(pub_path))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEYRING_DIR", "")
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_DEFAULT_GRACE_DAYS", 30)
    verify._load_vendor_public_key.cache_clear()

    data = tmp_path / "data"
    monkeypatch.setattr(config_mod, "SWG_DATA_ROOT", str(data), raising=False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVE_PATH", str(data / "license" / "active.token"), raising=False)
    monkeypatch.setattr(license_store, "_LICENSE_DATA_ROOT", data, raising=False)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())

    async def _this_box():
        return _Box()

    monkeypatch.setattr(identity, "get_box_identity", _this_box)

    # Community box: the image ships the Community Standard token and activates it at start.
    monkeypatch.setattr(config_mod, "SWG_LICENSE_AUTO_ACTIVATE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVATE_SHIPPED", True)
    community = verify.issue_license_token_for_tests(
        _claims(
            lic_id="lic-community-std",
            deployment_id="default",
            pack_type="community_standard",
            enabled_features=sorted(COMMUNITY_STANDARD_FEATURES),
            max_endpoints=25,
            expires_at=int(time.time()) + 86400 * 3650,
            jti="jti-c",
        ),
        private_key_pem=priv,
    )
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEY", community)
    license_store._invalidate_cache()
    yield priv
    license_store._invalidate_cache()
    verify._load_vendor_public_key.cache_clear()


def _sign(priv: str, **over: object) -> str:
    return verify.issue_license_token_for_tests(_claims(**over), private_key_pem=priv)


async def _restart() -> None:
    """What a sidecar restart does to the licence: a new process (no cache), then start-up."""
    license_store._invalidate_cache()
    await bootstrap.ensure_license_from_env()
    license_store._invalidate_cache()


async def _context():
    return await license_store.resolve_license_context(force_refresh=True)


@pytest.mark.asyncio
async def test_first_start_installs_the_shipped_community_licence(box) -> None:
    await _restart()
    ctx = await _context()
    assert ctx.status == LicenseStatus.ACTIVE
    assert ctx.payload.lic_id == "lic-community-std"


@pytest.mark.asyncio
async def test_paid_licence_survives_a_restart(box) -> None:
    await _restart()
    paid = _sign(box, lic_id="lic-business-1", pack_type="business", max_users=100, jti="jti-b")
    activated = await LicenseManager().activate(paid, actor="admin")
    assert activated.status == LicenseStatus.ACTIVE

    await _restart()
    ctx = await _context()
    assert ctx.status == LicenseStatus.ACTIVE
    assert ctx.payload.lic_id == "lic-business-1", "the shipped Community token replaced the paid licence"
    assert ctx.payload.max_users == 100

    await _restart()  # and again: still paid
    assert (await _context()).payload.lic_id == "lic-business-1"


async def _store_directly(token: str) -> None:
    payload, _status, _msg = verify.verify_license_token(token)
    await license_store.save_active_license(token, payload)


def _expired_paid(priv: str, lic_id: str = "lic-business-old") -> str:
    now = int(time.time())
    return _sign(
        priv,
        lic_id=lic_id,
        pack_type="business",
        max_users=100,
        max_endpoints=100,
        enabled_features=sorted(COMMUNITY_STANDARD_FEATURES | {"dlp_endpoint_enforce", "msp_fleet"}),
        issued_at=now - 400 * 86400,
        expires_at=now - 60 * 86400,
        jti=f"jti-{lic_id}",
    )


def _assert_runs_on_shipped_community(ctx) -> None:
    """The box works exactly like a Community box that never bought a licence."""
    assert ctx.is_valid, ctx
    assert ctx.payload is not None and ctx.payload.lic_id == "lic-community-std", ctx
    assert effective_enabled_features(ctx) == set(COMMUNITY_STANDARD_FEATURES)
    assert effective_enabled_features(ctx) != set(COMMUNITY_LITE_FEATURES)
    assert ctx.has_feature(Feature.DLP_SCANNING) and ctx.has_feature(Feature.EMAIL_FILTERING)
    assert not ctx.has_feature(Feature.MSP_FLEET), "paid-only features must not stay on"
    assert effective_max_users(ctx) == 25 and effective_max_endpoints(ctx) == 25


async def _licence_page() -> dict:
    auditor = Identity(tenant_id="global", user_id="auditor", claims={}, roles=["auditor"])
    return await license_routes.license_status(principal=auditor)


@pytest.mark.asyncio
async def test_expired_paid_licence_says_expired_and_runs_on_the_shipped_community_pack(box) -> None:
    expired = _expired_paid(box)
    await _store_directly(expired)

    await _restart()
    ctx = await _context()
    _assert_runs_on_shipped_community(ctx)
    assert ctx.held_status == LicenseStatus.EXPIRED
    assert ctx.held_payload.lic_id == "lic-business-old"
    assert await license_store._load_token_from_redis() == expired, "the paid licence stays stored"

    page = await _licence_page()
    assert page["status"] == "EXPIRED", page
    assert page["lic_id"] == "lic-business-old"
    assert "expired" in page["licence_plain"].lower()
    assert "Community" in page["warning"]
    assert page["effective_pack"] == "community-standard"
    assert page["running_on"]["lic_id"] == "lic-community-std"
    assert page["utilization"]["users"]["max"] == 25
    assert {r["id"] for r in page["feature_catalogue"] if r["state"] != "not_licensed"} == set(
        COMMUNITY_STANDARD_FEATURES
    )


@pytest.mark.asyncio
async def test_paid_licence_expiring_while_running_drops_to_community_not_lite(box) -> None:
    """No restart involved: the floor is applied wherever the licence is read."""
    await _store_directly(_expired_paid(box, "lic-business-run"))
    ctx = await _context()
    _assert_runs_on_shipped_community(ctx)
    assert ctx.held_status == LicenseStatus.EXPIRED


@pytest.mark.asyncio
async def test_invalid_paid_licence_says_invalid_and_runs_on_the_shipped_community_pack(box) -> None:
    # A paid licence for another appliance (for example a disk moved to new hardware).
    other_box = _sign(box, lic_id="lic-business-other", pack_type="business", deployment_id="dep-other", jti="jti-o")
    await _store_directly(other_box)

    await _restart()
    ctx = await _context()
    _assert_runs_on_shipped_community(ctx)
    assert ctx.held_status == LicenseStatus.INVALID
    page = await _licence_page()
    assert page["status"] == "INVALID", page
    assert page["lic_id"] == "lic-business-other"
    assert "Community" in page["warning"]


@pytest.mark.asyncio
async def test_tampered_paid_licence_is_not_overwritten(box) -> None:
    paid = _sign(box, lic_id="lic-business-t", pack_type="business", max_users=100, jti="jti-t")
    head, hdr, body, sig = paid.split(".")
    tampered = ".".join([head, hdr, body, sig[:-4] + ("AAAA" if not sig.endswith("AAAA") else "BBBB")])
    payload = LicensePayload.model_validate(_claims(lic_id="lic-business-t", pack_type="business"))
    await license_store.save_active_license(tampered, payload)

    await _restart()
    ctx = await _context()
    _assert_runs_on_shipped_community(ctx)
    assert ctx.held_status == LicenseStatus.INVALID
    assert await license_store._load_token_from_redis() == tampered
    assert (await _licence_page())["status"] == "INVALID"


@pytest.mark.asyncio
async def test_renewing_the_paid_licence_restores_paid_features(box) -> None:
    await _store_directly(_expired_paid(box))
    await _restart()
    _assert_runs_on_shipped_community(await _context())

    renewed = _sign(
        box,
        lic_id="lic-business-old",
        pack_type="business",
        max_users=100,
        enabled_features=sorted(COMMUNITY_STANDARD_FEATURES | {"msp_fleet"}),
        jti="jti-renewed",
    )
    assert (await LicenseManager().activate(renewed, actor="admin")).status == LicenseStatus.ACTIVE
    await _restart()
    ctx = await _context()
    assert ctx.status == LicenseStatus.ACTIVE and ctx.payload.lic_id == "lic-business-old"
    assert ctx.payload.jti == "jti-renewed"
    assert effective_max_users(ctx) == 100 and ctx.has_feature(Feature.MSP_FLEET)
    assert getattr(ctx, "held_status", None) is None
    page = await _licence_page()
    assert page["status"] == "ACTIVE" and "warning" not in page


@pytest.mark.asyncio
async def test_no_floor_on_a_box_that_shipped_no_community_licence(box, monkeypatch: pytest.MonkeyPatch) -> None:
    """Business/Company images ship no token: an expired licence there stays expired (Lite limits)."""
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVATE_SHIPPED", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEY", "")
    await _store_directly(_expired_paid(box))
    ctx = await _context()
    assert ctx.status == LicenseStatus.EXPIRED and not ctx.is_valid
    assert effective_enabled_features(ctx) == set(COMMUNITY_LITE_FEATURES)


@pytest.mark.asyncio
async def test_a_paid_start_up_token_is_never_used_as_the_floor(box, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a free (Community) pack can be the floor: a paid token in SWG_LICENSE_KEY is not one."""
    paid_env = _sign(box, lic_id="lic-business-env", pack_type="business", max_users=500, jti="jti-env")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEY", paid_env)
    await _store_directly(_expired_paid(box))
    ctx = await _context()
    assert ctx.status == LicenseStatus.EXPIRED and not ctx.is_valid


@pytest.mark.asyncio
async def test_expired_old_community_licence_is_replaced_by_the_shipped_one(box) -> None:
    """An image update ships a new Community token: an expired older one must not block it."""
    now = int(time.time())
    old = _sign(
        box,
        lic_id="lic-community-2025",
        deployment_id="default",
        pack_type="community_standard",
        issued_at=now - 800 * 86400,
        expires_at=now - 400 * 86400,
        jti="jti-c-old",
    )
    await _store_directly(old)

    await _restart()
    ctx = await _context()
    assert ctx.status == LicenseStatus.ACTIVE
    assert ctx.payload.lic_id == "lic-community-std"


# --- Round 3: one story everywhere, and an honest activation audit row ----------------------------

STORY = {
    "EXPIRED": "Paid licence EXPIRED; running on the Community pack",
    "INVALID": "Paid licence INVALID; running on the Community pack",
}


async def _store_failing_paid(priv: str, state: str) -> str:
    if state == "EXPIRED":
        token = _expired_paid(priv, "lic-business-old")
    else:
        token = _sign(priv, lic_id="lic-business-old", pack_type="business", deployment_id="dep-other", jti="jti-o")
    await _store_directly(token)
    await _restart()
    return token


async def _about(monkeypatch: pytest.MonkeyPatch) -> dict:
    from unittest.mock import AsyncMock

    import sidecar.app.modules as modules_pkg

    monkeypatch.setattr(modules_pkg, "effective_modules_snapshot", AsyncMock(return_value={"modules": {}}))
    auditor = Identity(tenant_id="global", user_id="auditor", claims={}, roles=["auditor"])
    return await license_routes.about_box(principal=auditor)


async def _pilot_list(monkeypatch: pytest.MonkeyPatch) -> dict:
    from datetime import datetime, timezone
    from unittest.mock import AsyncMock

    from sidecar.app.pilot import admin_routes as pilot_admin

    doc = {
        "device_id": "dev-1",
        "hostname": "WIN11-01",
        "status": "active",
        "last_heartbeat": datetime.now(timezone.utc),
        "tenant_id": "global",
    }
    store_list = AsyncMock(return_value=[doc])
    monkeypatch.setattr(pilot_admin.store, "count_active_endpoints", AsyncMock(return_value=1))
    monkeypatch.setattr(pilot_admin.store, "list_endpoints", store_list)
    monkeypatch.setattr(pilot_admin, "_ad_names_by_host", AsyncMock(return_value={}))
    reader = Identity(tenant_id="global", user_id="helpdesk", claims={}, roles=["endpoint_reader"])
    # Called directly, so every query arg is passed (FastAPI Query defaults only resolve over HTTP).
    body = await pilot_admin.list_endpoints(
        skip=0, limit=100, status="live", q="", health="", order="heartbeat", principal=reader
    )
    # The server-paged list still reads its rows from the patched store, not a real Mongo.
    store_list.assert_awaited_once()
    assert store_list.await_args.kwargs["status"] == "live"
    return body


def _cli_show_license(monkeypatch: pytest.MonkeyPatch, page: dict, capsys) -> str:
    import argparse
    import importlib.util
    import json as _json

    spec = importlib.util.spec_from_file_location("swg_admin_ops05_r3", ROOT_DIR / "scripts" / "ops" / "swg-admin.py")
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    calls: list[tuple[str, str]] = []

    def _http_json(method, path, **_k):
        calls.append((method, path))
        return 200, _json.loads(_json.dumps(page, default=str))

    monkeypatch.setattr(cli, "_require_token", lambda roles=None: "test-token")
    monkeypatch.setattr(cli, "_http_json", _http_json)
    capsys.readouterr()
    assert cli.cmd_show_license(argparse.Namespace()) == 0
    assert calls == [("GET", "/admin/license/status")]
    return capsys.readouterr().out


ROOT_DIR = Path(__file__).resolve().parents[2]


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["EXPIRED", "INVALID"])
async def test_every_licence_surface_tells_the_same_story(box, monkeypatch, capsys, state: str) -> None:
    await _store_failing_paid(box, state)
    story = STORY[state]

    page = await _licence_page()
    assert (page["status"], page["licence_plain"], page["message"]) == (state, story, story), page

    about = await _about(monkeypatch)
    assert about["licence"]["status"] == state, about["licence"]
    assert about["licence"]["plain"] == story and about["licence"]["message"] == story
    assert about["licence"]["running_on"] == "community_standard"

    pilot = await _pilot_list(monkeypatch)
    assert pilot["license"]["status"] == state, pilot["license"]
    assert pilot["license"]["message"] == story
    assert pilot["license"]["running_on"] == "community_standard"
    row = pilot["items"][0]
    assert row["license_status"] == state and row["licence_story"] == story, row
    assert row["appliance_license_valid"] is True, "the box still works on the Community pack"

    out = _cli_show_license(monkeypatch, page, capsys)
    assert story in out and f'"status": "{state}"' in out, out

    for shown in (page["status"], about["licence"]["status"], pilot["license"]["status"], row["license_status"]):
        assert shown != "ACTIVE"


@pytest.mark.asyncio
async def test_surfaces_are_unchanged_when_the_paid_licence_is_valid(box, monkeypatch) -> None:
    paid = _sign(box, lic_id="lic-business-ok", pack_type="business", max_users=100, jti="jti-ok")
    await LicenseManager().activate(paid, actor="admin")
    page = await _licence_page()
    about = await _about(monkeypatch)
    pilot = await _pilot_list(monkeypatch)
    assert page["status"] == "ACTIVE" and "warning" not in page
    assert about["licence"]["status"] == "ACTIVE" and "running_on" not in about["licence"]
    assert pilot["license"]["status"] == "ACTIVE" and "running_on" not in pilot["license"]
    assert pilot["items"][0]["license_status"] == "ACTIVE" and "licence_story" not in pilot["items"][0]


async def _audit_rows(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    import sidecar.app.admin_audit_chain as chain

    rows: list[dict] = []

    async def _append(_coll, *, meta_coll, **kwargs):
        rows.append(kwargs)

    monkeypatch.setattr(database_mod, "admin_audit_collection", object(), raising=False)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", object(), raising=False)
    monkeypatch.setattr(chain, "append_admin_audit_entry", _append)
    return rows


@pytest.mark.asyncio
async def test_activation_audit_names_the_stored_paid_licence_being_replaced(box, monkeypatch) -> None:
    await _store_failing_paid(box, "EXPIRED")
    rows = await _audit_rows(monkeypatch)
    renewed = _sign(box, lic_id="lic-business-new", pack_type="business", max_users=100, jti="jti-new")
    assert (await LicenseManager().activate(renewed, actor="admin")).status == LicenseStatus.ACTIVE

    details = [r["details"] for r in rows if r.get("action") == "license.activated"][-1]
    assert details["old_lic_id"] == "lic-business-old", details
    assert details["new_lic_id"] == "lic-business-new"
    assert details["was_running_on_community_pack"] is True
    assert details["old_lic_status"] == "EXPIRED"


@pytest.mark.asyncio
async def test_activation_audit_without_the_floor_says_so(box, monkeypatch) -> None:
    await _restart()  # the shipped Community licence, valid
    rows = await _audit_rows(monkeypatch)
    paid = _sign(box, lic_id="lic-business-first", pack_type="business", max_users=100, jti="jti-first")
    await LicenseManager().activate(paid, actor="admin")
    details = [r["details"] for r in rows if r.get("action") == "license.activated"][-1]
    assert details["old_lic_id"] == "lic-community-std"
    assert details["was_running_on_community_pack"] is False


# --- Round 4: the story names a paid licence only when it is one; peek sees the floor ------------


@pytest.mark.asyncio
async def test_story_does_not_say_paid_when_the_held_licence_is_a_free_pack(box, monkeypatch) -> None:
    """An older Community licence expires while the box runs (or start-up could not replace it):
    the box is floored, but nothing paid was ever bought, so no surface may say 'Paid licence'."""
    from sidecar.app.licensing.floor import licence_story

    now = int(time.time())
    old = _sign(
        box,
        lic_id="lic-community-2025",
        deployment_id="default",
        pack_type="community_standard",
        enabled_features=sorted(COMMUNITY_STANDARD_FEATURES),
        max_endpoints=25,
        issued_at=now - 800 * 86400,
        expires_at=now - 400 * 86400,
        jti="jti-c-old",
    )
    await _store_directly(old)
    ctx = await _context()
    _assert_runs_on_shipped_community(ctx)
    assert ctx.held_status == LicenseStatus.EXPIRED

    story = licence_story(ctx)
    assert story is not None and story["status"] == "EXPIRED"
    assert story["story"] == "Stored licence EXPIRED; running on the Community pack", story
    page = await _licence_page()
    about = await _about(monkeypatch)
    for shown in (page["licence_plain"], page["message"], about["licence"]["plain"]):
        assert "Paid" not in shown, shown


@pytest.mark.asyncio
async def test_story_does_not_say_paid_when_the_held_pack_cannot_be_read(box) -> None:
    """A tampered token: the verifier gives no claims, so its pack is unknown, not 'Paid'."""
    from sidecar.app.licensing.floor import licence_story

    paid = _sign(box, lic_id="lic-business-t", pack_type="business", max_users=100, jti="jti-t")
    head, hdr, body, sig = paid.split(".")
    tampered = ".".join([head, hdr, body, sig[:-4] + ("AAAA" if not sig.endswith("AAAA") else "BBBB")])
    payload = LicensePayload.model_validate(_claims(lic_id="lic-business-t", pack_type="business"))
    await license_store.save_active_license(tampered, payload)
    ctx = await _context()
    _assert_runs_on_shipped_community(ctx)
    assert licence_story(ctx)["story"] == "Stored licence INVALID; running on the Community pack"


@pytest.mark.asyncio
async def test_peek_license_context_returns_the_floored_context(box) -> None:
    """The sync helper (RBI pool cap) must see the tier the box runs on, not the expired paid licence."""
    await _store_directly(_expired_paid(box))
    await _context()  # fills the in-process cache with the stored (expired) licence
    peeked = license_store.peek_license_context()
    assert peeked is not None
    _assert_runs_on_shipped_community(peeked)
    assert peeked.held_status == LicenseStatus.EXPIRED


@pytest.mark.asyncio
async def test_peek_license_context_unchanged_without_the_floor(box) -> None:
    assert license_store.peek_license_context() is None  # nothing loaded yet
    paid = _sign(box, lic_id="lic-business-ok", pack_type="business", max_users=100, jti="jti-ok")
    await LicenseManager().activate(paid, actor="admin")
    await _context()
    peeked = license_store.peek_license_context()
    assert peeked.status == LicenseStatus.ACTIVE and peeked.payload.lic_id == "lic-business-ok"
    assert getattr(peeked, "held_status", None) is None

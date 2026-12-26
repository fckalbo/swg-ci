"""W7 parity row 14: the Linux software catalogue under the OS-bound signed payload.

Design: docs/design/w7-software-sign-v2.md. The plan calls it "signed payload v2"; on the wire it is
the kind ``swg-agent-software-v3`` in the field ``signature_v3``, because ``-v2`` / ``signature_v2``
already name the F-115 freshness form. It covers every v2 field plus ``os``, ``format`` and ``arch``
(the CPU architecture, CTO ruling Q4).

- A Linux PC is offered its ``.deb`` rows, signed with the OS-bound form only (no v1 or F-115 v2
  signature: an agent that does not know the new form refuses the row as unsigned).
- A Windows PC never gets a ``.deb`` row (nor a ``.deb``'s hash under an ``.msi`` URL).
- A Windows row keeps its v1 and F-115 v2 signatures over the same bytes as before (old agents),
  and also carries the OS-bound form (``os=windows``, ``format=msi``).

These tests are written before the change (tests first). Keys are test-only.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any
from unittest.mock import AsyncMock

import pytest
from cryptography.exceptions import InvalidSignature

from sidecar.app.pilot import desired_state as ds
from sidecar.app.pilot import software_signing as sw
from sidecar.tests.test_pilot_software_signing import _PEM, VECTOR, _box, _License, _verify, _VECTOR_SEED

# ---------- shared vector (same literals in pilot-connector/internal/engine/software/sign_v3*_test.go) ----------

V3_KIND = "swg-agent-software-v3"
V3_ISSUED_AT = "2026-12-18T12:00:00Z"
# sha256(b"amastan-w7-v3-vector-msi") and sha256(debBytes(4096)) of deb_linux_test.go.
V3_VECTOR = [
    (
        {
            "id": "chrome",
            "version": "131.0.6778.86",
            "url": "/pilot/packages/chrome/131.0.6778.86",
            "sha256": "36138d22fcbcf19e22b4dd6601a7a55d2b08b6bfcfe062aca41dc0bb8b50b212",
            "os": "windows",
            "format": "msi",
            "arch": "amd64",
            "counter": 1,
            "issued_at": V3_ISSUED_AT,
        },
        '{"arch":"amd64","args":[],"counter":1,"format":"msi","issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-software-v3",'
        '"name":"chrome","os":"windows","sha256":"36138d22fcbcf19e22b4dd6601a7a55d2b08b6bfcfe062aca41dc0bb8b50b212",'
        '"url":"/pilot/packages/chrome/131.0.6778.86","version":"131.0.6778.86"}',
        "CvQRSrefWrGKPZkAAO6OPEhuY2FfEweCHvrN6FotKh6unYkDp+mU58B4Nf7twM+q0hWkA2OmM8i7WJIaL9ZDDQ==",
    ),
    (
        {
            "id": "chrome",
            "version": "131.0.6778.85-1",
            "url": "/pilot/packages/chrome/131.0.6778.85-1.deb",
            "sha256": "7daacd73df6885270d4be6e2f45105338fbfe8cd8a8102e977026d13041e88ce",
            "os": "linux",
            "format": "deb",
            "arch": "amd64",
            "counter": 1,
            "issued_at": V3_ISSUED_AT,
        },
        '{"arch":"amd64","args":[],"counter":1,"format":"deb","issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-software-v3",'
        '"name":"chrome","os":"linux","sha256":"7daacd73df6885270d4be6e2f45105338fbfe8cd8a8102e977026d13041e88ce",'
        '"url":"/pilot/packages/chrome/131.0.6778.85-1.deb","version":"131.0.6778.85-1"}',
        "n2SrF/xsnHK/VWoZoXDxToyFy34QdjRtxuyx8nHes91py2aMjPCU0oznb8ujFszNTgzUyoWlPMZmeH0DIFlyDg==",
    ),
]


def _v3_message(row: dict[str, Any]) -> bytes:
    """The OS-bound signed form. Missing today: the test fails here with the reason, not an ImportError."""
    fn = getattr(sw, "software_message_v3", None)
    if fn is None:
        pytest.fail(
            "software_signing has no OS-bound signing form (software_message_v3 over "
            "name/version/url/sha256/args/counter/issued_at/os/format/arch, kind swg-agent-software-v3)"
        )
    return fn(row)


# ---------- the catalogue: one chrome per OS, as the packages store holds them ----------

MSI_SHA = "11" * 32
DEB_SHA = "22" * 32


def _packages() -> list[dict[str, Any]]:
    # A legacy record has no "format": it is the Windows installer. The .deb record is listed last,
    # so a store keyed by browser id alone hands the Windows PC the .deb's hash.
    return [
        {"browser_id": "chrome", "version": "131.0.6778.86", "sha256": MSI_SHA, "ready": True},
        {"browser_id": "firefox", "version": "128.5.0esr", "sha256": "33" * 32, "ready": True},
        {
            "browser_id": "chrome",
            "version": "131.0.6778.85-1",
            "sha256": DEB_SHA,
            "ready": True,
            "format": "deb",
            "os": "linux",
        },
    ]


def _appliance(monkeypatch: pytest.MonkeyPatch, box, os_name: str | None) -> None:
    """build_desired_state for dev-1 whose enrolment recorded ``os_name``; the real catalogue code
    (browser_catalog.deploy) runs over the packages store above, deploy target: chrome to all."""
    monkeypatch.setattr(ds, "resolve_license_context", AsyncMock(return_value=_License()))
    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 3}))
    monkeypatch.setattr("sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "AA", "ca_cert_pem": _PEM})
    monkeypatch.setattr("sidecar.app.rbi_pending.peek_rbi_launch", AsyncMock(return_value=None))
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(return_value=box))
    monkeypatch.delenv("SWG_AGENT_LINUX_RELEASED", raising=False)  # no self-update row here
    monkeypatch.setattr("sidecar.app.browser_catalog.store.load_deploy", AsyncMock(return_value={"target": "all", "browser_ids": ["chrome"]}))
    monkeypatch.setattr("sidecar.app.browser_catalog.store.list_packages", AsyncMock(return_value=_packages()))
    monkeypatch.setattr("sidecar.app.browser_catalog.store.load_device_overlay", AsyncMock(return_value=[]))

    doc: dict[str, Any] = {"device_id": "dev-1", "tenant_id": "global", "arch": "amd64"}
    if os_name is not None:
        doc["os"] = os_name

    class _Endpoints:
        async def find_one(self, _q):
            return dict(doc)

    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: _Endpoints())


def _rows(body: dict[str, Any]) -> list[dict[str, Any]]:
    return list(body["software"].get("browsers") or []) + list(body["software"].get("available") or [])


# ---------- the signed form ----------


@pytest.mark.parametrize("entry,msg,sig", V3_VECTOR)
def test_os_bound_form_matches_the_shared_vector(entry, msg, sig) -> None:
    box = _box(_VECTOR_SEED)
    assert sw.__dict__.get("SOFTWARE_KIND_V3") == V3_KIND, "no SOFTWARE_KIND_V3 = swg-agent-software-v3"
    assert _v3_message(entry) == msg.encode("ascii")
    assert base64.b64encode(box.sign(_v3_message(entry))).decode() == sig


def test_os_bound_signature_never_stands_for_another_os_format_or_form() -> None:
    box = _box()
    row = dict(V3_VECTOR[1][0])
    sig = base64.b64encode(box.sign(_v3_message(row))).decode()
    _verify(box, _v3_message(row), sig)
    for field, value in (("os", "windows"), ("format", "msi"), ("arch", "arm64"), ("counter", 2), ("url", "/pilot/packages/chrome/1")):
        with pytest.raises(InvalidSignature):
            _verify(box, _v3_message({**row, field: value}), sig)
    # Nor as the F-115 v2 form or the legacy form of the same row.
    with pytest.raises(InvalidSignature):
        _verify(box, sw.software_message_v2(row), sig)
    with pytest.raises(InvalidSignature):
        _verify(box, sw.software_message(row), sig)


def test_v1_and_v2_bytes_ignore_os_and_format() -> None:
    """Guard (passes before and after): old agents rebuild v1/v2 without os/format, so the new
    fields on a row must not enter those bytes (PF11 / F-115 vectors unchanged)."""
    entry, msg, _sig = VECTOR[0]
    assert sw.software_message({**entry, "os": "linux", "format": "deb"}) == msg.encode("ascii")
    fresh = {**entry, "counter": 1, "issued_at": V3_ISSUED_AT}
    assert sw.software_message_v2({**fresh, "os": "linux", "format": "deb"}) == sw.software_message_v2(fresh)


# ---------- desired state: a Linux PC ----------


@pytest.mark.asyncio
async def test_linux_pc_is_offered_its_deb_rows_signed_with_the_os_bound_form_only(monkeypatch: pytest.MonkeyPatch) -> None:
    box = _box()
    _appliance(monkeypatch, box, "linux")
    body = await ds.build_desired_state("global", "dev-1")
    browsers = body["software"]["browsers"]
    assert [r["id"] for r in browsers] == ["chrome"], f"a Linux PC got no .deb catalogue row: {body['software']}"
    row = browsers[0]
    assert (row.get("os"), row.get("format"), row.get("arch")) == ("linux", "deb", "amd64")
    assert row["sha256"] == DEB_SHA and row["version"] == "131.0.6778.85-1"
    assert row["url"] == "/pilot/packages/chrome/131.0.6778.85-1.deb"
    assert int(row.get("counter") or 0) > 0 and row.get("issued_at")
    _verify(box, _v3_message(row), row["signature_v3"])
    # No form an agent without the OS binding would accept: it refuses the row as unsigned.
    assert "signature" not in row and "signature_v2" not in row
    # No Windows installer anywhere in a Linux PC's state.
    assert all(r.get("format") == "deb" and r["url"].endswith(".deb") for r in _rows(body)), _rows(body)


@pytest.mark.asyncio
async def test_linux_self_update_row_is_signed_with_the_os_bound_form_only(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """The amastan-agent row is a .deb for a Linux PC like the catalogue rows (open question Q2 in
    the design note: no Linux agent before this form is deployed, so it needs no legacy form)."""
    from sidecar.tests.test_pilot_software_signing import _deps

    box = _box()
    _deps(monkeypatch, box)

    class _Endpoints:
        async def find_one(self, _q):
            return {"device_id": "dev-1", "tenant_id": "global", "os": "linux", "arch": "amd64"}

    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: _Endpoints())
    body = await ds.build_desired_state("global", "dev-1")
    rows = [r for r in body["software"]["available"] if r["id"] == "amastan-agent"]
    assert len(rows) == 1
    row = rows[0]
    assert (row.get("os"), row.get("format"), row.get("arch")) == ("linux", "deb", "amd64"), row
    _verify(box, _v3_message(row), row.get("signature_v3") or "")
    assert "signature" not in row and "signature_v2" not in row


# ---------- desired state: a Windows PC ----------


@pytest.mark.asyncio
@pytest.mark.parametrize("os_name", ["windows", "Windows 11 Pro", None])
async def test_windows_pc_never_gets_a_deb_row(monkeypatch: pytest.MonkeyPatch, os_name: str | None) -> None:
    """``None``: a record from before the agent said its OS is a Windows PC (legacy)."""
    box = _box()
    _appliance(monkeypatch, box, os_name)
    body = await ds.build_desired_state("global", "dev-1")
    rows = _rows(body)
    assert rows, "the Windows catalogue disappeared"
    for row in rows:
        assert not row["url"].endswith(".deb"), row
        assert row["sha256"] != DEB_SHA, f"the .deb's hash offered to a Windows PC: {row}"
        assert (row.get("os"), row.get("format"), row.get("arch")) == ("windows", "msi", "amd64"), row
    chrome = [r for r in body["software"]["browsers"] if r["id"] == "chrome"]
    assert len(chrome) == 1 and chrome[0]["sha256"] == MSI_SHA


@pytest.mark.asyncio
async def test_windows_rows_keep_their_old_signatures_and_add_the_os_bound_form(monkeypatch: pytest.MonkeyPatch) -> None:
    box = _box()
    _appliance(monkeypatch, box, "windows")
    body = await ds.build_desired_state("global", "dev-1")
    for row in _rows(body):
        # What an old Windows agent verifies, over the same bytes as before.
        _verify(box, sw.software_message(row), row["signature"])
        _verify(box, sw.software_message_v2(row), row["signature_v2"])
        # What a new one verifies.
        assert "signature_v3" in row, f"no OS-bound signature on a Windows row: {row}"
        _verify(box, _v3_message(row), row["signature_v3"])


@pytest.mark.asyncio
async def test_a_pc_of_another_os_gets_no_catalogue_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """A macOS PC (no agent today) is offered neither the .msi nor the .deb rows."""
    _appliance(monkeypatch, _box(), "darwin")
    body = await ds.build_desired_state("global", "dev-1")
    assert _rows(body) == [], body["software"]


def test_the_catalogue_never_hands_a_windows_pc_a_deb_hash() -> None:
    """deploy.py:54 / :69: packages keyed by browser id alone, the last record wins. With a .deb record
    listed after the .msi one, a Windows PC gets the .deb's hash under the .msi URL."""
    from sidecar.app.browser_catalog import deploy

    assigned = deploy.software_for_device(
        deploy={"target": "all", "browser_ids": ["chrome"]}, packages=_packages(), device_id="dev-1"
    )
    available = deploy.available_software(_packages())
    for row in assigned + available:
        assert not row["url"].endswith(".deb"), row
        assert row["sha256"] != DEB_SHA, f"the .deb's hash under a Windows URL: {row}"
    assert [(r["id"], r["sha256"]) for r in assigned] == [("chrome", MSI_SHA)]


@pytest.mark.asyncio
async def test_a_linux_pc_of_another_architecture_is_offered_no_amd64_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """The .deb rows are amd64 (W7); an arm64 PC, or one that has not said its architecture, gets none."""
    for arch in ("arm64", None):
        _appliance(monkeypatch, _box(), "linux")

        class _Endpoints:
            async def find_one(self, _q, arch=arch):
                doc = {"device_id": "dev-1", "tenant_id": "global", "os": "linux"}
                if arch:
                    doc["arch"] = arch
                return doc

        monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: _Endpoints())
        body = await ds.build_desired_state("global", "dev-1")
        assert _rows(body) == [], (arch, body["software"])


def test_shared_vector_hashes_are_what_the_go_side_downloads() -> None:
    """Guard: the vector hashes are the payloads the Go tests serve (keeps both suites honest)."""
    assert hashlib.sha256(b"amastan-w7-v3-vector-msi").hexdigest() == V3_VECTOR[0][0]["sha256"]


# ---------- the packages store: a .deb beside the .msi ----------


@pytest.mark.asyncio
async def test_a_deb_upload_is_checked_and_kept_beside_the_msi(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.browser_catalog import store
    from sidecar.app.browser_catalog.packages import save_upload
    from sidecar.tests.test_w7_linux_pack import make_deb

    store.reset_memory_store()
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr("sidecar.app.config.BROWSER_PACKAGES_DIR", str(tmp_path))
    try:
        msi = await save_upload("global", "chrome", "chrome.msi", b"msi-bytes")
        deb = await save_upload("global", "chrome", "anything.deb", make_deb("131.0.6778.85-1", package="google-chrome-stable"))
        assert (msi["format"], deb["format"]) == ("msi", "deb")
        assert deb["version"] == "131.0.6778.85-1"  # from the package's own control file
        assert (tmp_path / "chrome" / "131.0.6778.85-1.deb").is_file()
        rows = await store.list_packages("global")
        assert sorted(r["format"] for r in rows if r["browser_id"] == "chrome") == ["deb", "msi"]
        for bad, why in (
            (make_deb("1", package="amastan-agent"), "package"),
            (make_deb("1", arch="arm64", package="google-chrome-stable"), "amd64"),
            (b"not a deb", "Debian"),
        ):
            with pytest.raises(ValueError, match=why):
                await save_upload("global", "chrome", "x.deb", bad)
    finally:
        store.reset_memory_store()


@pytest.mark.asyncio
async def test_a_catalogue_deb_is_served_on_the_tls_listener_to_a_linux_pc_only(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import config
    from sidecar.app.browser_catalog import store
    from sidecar.app.browser_catalog.packages import save_upload
    from sidecar.tests.test_w7_linux_pack import _client, _recorded, make_deb

    store.reset_memory_store()
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr("sidecar.app.config.BROWSER_PACKAGES_DIR", str(tmp_path))
    try:
        body = make_deb("131.0.6778.85-1", package="google-chrome-stable")
        await save_upload("global", "chrome", "c.deb", body)
        url = "/pilot/packages/chrome/131.0.6778.85-1.deb"
        _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "linux", "arch": "amd64"})
        ok = _client(config.SIDECAR_PILOT_TLS_PORT).get(url)
        assert ok.status_code == 200 and ok.content == body
        for port in (config.SIDECAR_DATA_PLANE_PORT, 8000):  # never over :8010 nor another port
            assert _client(port).get(url).status_code == 404, port
        _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "windows"})
        assert _client(config.SIDECAR_PILOT_TLS_PORT).get(url).status_code == 404
    finally:
        store.reset_memory_store()


def _memory_store(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from sidecar.app.browser_catalog import store

    store.reset_memory_store()
    monkeypatch.setattr("sidecar.app.database.redis_client", None)
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: None)
    monkeypatch.setattr("sidecar.app.config.BROWSER_PACKAGES_DIR", str(tmp_path))


@pytest.mark.asyncio
async def test_an_msi_whose_version_ends_in_deb_is_never_stored_nor_offered(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review P3: ``chrome.deb.msi`` became version ``chrome.deb``, whose Windows URL
    /pilot/packages/chrome/chrome.deb is the .deb route's path."""
    from sidecar.app.browser_catalog import deploy, store
    from sidecar.app.browser_catalog.packages import save_upload

    _memory_store(monkeypatch, tmp_path)
    try:
        with pytest.raises(ValueError, match=r"\.deb"):
            await save_upload("global", "chrome", "chrome.deb.msi", b"msi-bytes")
        assert await store.list_packages("global") == []
        # A record of that shape already in a store (from before the check) is not offered either.
        old = [{"browser_id": "chrome", "version": "chrome.deb", "sha256": MSI_SHA, "ready": True}]
        target = {"target": "all", "browser_ids": ["chrome"]}
        assert deploy.software_for_device(deploy=target, packages=old, device_id="dev-1") == []
        assert deploy.available_software(old) == []
    finally:
        store.reset_memory_store()


@pytest.mark.asyncio
async def test_deploy_readiness_is_checked_in_the_formats_deployed(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review P4: a ready .deb alone must not make a Windows deploy (or a Windows PC's request) look ready."""
    from fastapi import HTTPException

    from sidecar.app.auth import Identity
    from sidecar.app.browser_catalog import routes, store
    from sidecar.app.browser_catalog.packages import save_upload
    from sidecar.tests.test_w7_linux_pack import _recorded, make_deb

    _memory_store(monkeypatch, tmp_path)
    admin = Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin"])
    try:
        await save_upload("global", "chrome", "c.deb", make_deb("131.0.6778.85-1", package="google-chrome-stable"))
        with pytest.raises(HTTPException) as exc:
            await routes.browsers_deploy_post(routes.DeployBody(browser_ids=["chrome"]), principal=admin)
        assert exc.value.status_code == 409  # the Windows installer is not ready
        done = await routes.browsers_deploy_post(routes.DeployBody(browser_ids=["chrome"], formats=["deb"]), principal=admin)
        assert done["browser_ids"] == ["chrome"]

        _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "windows"})
        with pytest.raises(HTTPException) as exc:
            await routes.device_software_put("dev-1", routes.DeviceSoftwareBody(browser_ids=["chrome"]), principal=admin)
        assert exc.value.status_code == 409
        with pytest.raises(HTTPException) as exc:
            await routes.pilot_software_request(routes.SoftwareRequestBody(browser_id="chrome"), device={"device_id": "dev-1", "tenant_id": "global"})
        assert exc.value.status_code == 409

        _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "linux", "arch": "amd64"})
        got = await routes.pilot_software_request(routes.SoftwareRequestBody(browser_id="chrome"), device={"device_id": "dev-1", "tenant_id": "global"})
        assert got["browser_ids"] == ["chrome"]
    finally:
        store.reset_memory_store()


# The appliance fixture of the Linux pack tests (released agent, generic .deb, box key).
from sidecar.tests.test_w7_linux_pack import appliance  # noqa: E402,F401

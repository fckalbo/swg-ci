"""W7-LINUX L7: the Linux agent's per-appliance bundle and its self-update source (parity rows 17, 23, 24).

- The Linux bundle must carry ``appliance-address.json``: the Linux agent refuses to enrol without
  it (pilot-connector/internal/linuxagent/enroll_linux.go compares --server with the data address
  it names). Its source is ``SWG_DATA_IP`` with the same rules as the Windows enrolment URL
  (appliance mode, a literal IP, not loopback / unspecified / link-local / multicast).
- The console bundle carries the generic ``.deb`` + the pin file (``ca.crt``, ``box-public-key.pem``,
  ``appliance-address.json``) and a per-appliance ``.deb`` with that pin inside
  (``/usr/share/amastan-agent/bundle``), so a double-click install opens the first-run window.
- Self-update: a Linux PC's desired state offers the ``amastan-agent`` row in ``software.available``
  (signed with the box key like every Windows row), and the appliance serves that ``.deb`` on the
  data TLS listener (:8443) only, never on the :8010 enrolment listener.

Keys, CAs and packages here are generated; nothing is a real key or a real agent.
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config
from sidecar.app.pilot import agent_package
from sidecar.tests.test_agent_package_appliance_ca import _ca_pem
from sidecar.tests.test_pilot_agent_package import _mock_box_identity

RELEASE_FLAG = "SWG_AGENT_LINUX_RELEASED"
DATA = "203.0.113.79"
MGMT = "203.0.113.78"
BUNDLE = ("ca.crt", "box-public-key.pem", "appliance-address.json")


# --- a minimal .deb, written the way dpkg-deb writes one ------------------------------------------


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = io.BytesIO()
    out.write(b"!<arch>\n")
    for name, data in members:
        out.write(f"{name:<16}{0:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n".encode())
        out.write(data)
        if len(data) % 2:
            out.write(b"\n")
    return out.getvalue()


def _tar_xz(entries: list[tuple[str, bytes | None, int]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for name, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid, info.uname, info.gname, info.mtime = mode, 0, 0, "root", "root", 1_700_000_000
            if data is None:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return lzma.compress(raw.getvalue())


def make_deb(version: str = "1.2.0", arch: str = "amd64", package: str = "amastan-agent", extra: list | None = None) -> bytes:
    control = f"Package: {package}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: t <t@example.invalid>\nDescription: test\n"
    data = [
        ("./", None, 0o755),
        ("./usr/", None, 0o755),
        ("./usr/bin/", None, 0o755),
        ("./usr/bin/amastan-agent", b"#!/bin/sh\nexit 0\n", 0o755),
    ] + list(extra or [])
    return _ar(
        [
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", _tar_xz([("./", None, 0o755), ("./control", control.encode(), 0o644)])),
            ("data.tar.xz", _tar_xz(data)),
        ]
    )


def read_ar(deb: bytes) -> list[tuple[str, bytes]]:
    assert deb[:8] == b"!<arch>\n"
    out, i = [], 8
    while i < len(deb):
        head = deb[i : i + 60]
        name = head[:16].decode().strip().rstrip("/")
        size = int(head[48:58].decode().strip())
        out.append((name, deb[i + 60 : i + 60 + size]))
        i += 60 + size + (size % 2)
    return out


def data_members(deb: bytes) -> dict[str, tarfile.TarInfo]:
    data = dict(read_ar(deb))["data.tar.xz"]
    with tarfile.open(fileobj=io.BytesIO(lzma.decompress(data))) as tf:
        return {m.name: m for m in tf.getmembers()}


def data_file(deb: bytes, name: str) -> bytes:
    data = dict(read_ar(deb))["data.tar.xz"]
    with tarfile.open(fileobj=io.BytesIO(lzma.decompress(data))) as tf:
        f = tf.extractfile(name)
        assert f is not None
        return f.read()


# --- fixtures -------------------------------------------------------------------------------------


def _box_pem() -> bytes:
    return Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture
def appliance(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict:
    """A released Linux agent on an appliance with both roles, its CA and a generic .deb."""
    monkeypatch.setattr(config, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config, "SWG_DATA_IP", DATA)
    monkeypatch.setattr(config, "SWG_MGMT_IP", MGMT)
    monkeypatch.setenv(RELEASE_FLAG, "1")
    certs = tmp_path / "certs"
    certs.mkdir()
    ca = _ca_pem()
    (certs / "ca.crt").write_bytes(ca)
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    pkg = tmp_path / "SWG-Agent-Linux"
    pkg.mkdir()
    generic = make_deb("1.2.0", "amd64")
    (pkg / "amastan-agent_1.2.0_amd64.deb").write_bytes(generic)
    (pkg / "README.md").write_text("guide\n", encoding="utf-8")
    (pkg / "appliance-address.json").write_text('{"version":1,"data_address":"198.51.100.1"}')  # planted: never shipped
    monkeypatch.setenv("SWG_AGENT_LINUX_DIR", str(pkg))
    cache = tmp_path / "packages"
    monkeypatch.setattr(config, "BROWSER_PACKAGES_DIR", str(cache), raising=False)
    return {"ca": ca, "pkg": pkg, "generic": generic, "key": _box_pem(), "cache": cache}


def _zip(payload: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        names = zf.namelist()
        assert len(names) == len(set(names)), names
        return {n: zf.read(n) for n in names}


# --- appliance-address.json -----------------------------------------------------------------------


def test_linux_bundle_names_the_data_and_management_roles(appliance: dict) -> None:
    files = _zip(agent_package.build_linux_agent_zip_bytes(box_public_pem=appliance["key"])[0])
    doc = json.loads(files["appliance-address.json"])
    assert doc == {"version": 1, "data_address": DATA, "management_address": MGMT}
    assert files["ca.crt"] == appliance["ca"]
    assert files["box-public-key.pem"] == appliance["key"]


@pytest.mark.parametrize("data", ["", "appliance.example", "127.0.0.1", "0.0.0.0", "169.254.1.2", "224.0.0.1", "::"])
def test_linux_bundle_refused_without_a_usable_data_address(appliance: dict, monkeypatch: pytest.MonkeyPatch, data: str) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", data)
    with pytest.raises(ValueError, match="data address"):
        agent_package.build_linux_agent_zip_bytes(box_public_pem=appliance["key"])
    info = agent_package.agent_linux_info()
    assert info["available"] is False and info["reason"] == "no_data_address"


def test_linux_bundle_refused_outside_appliance_mode(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "SWG_APPLIANCE_MODE", False)
    with pytest.raises(ValueError, match="data address"):
        agent_package.build_linux_agent_zip_bytes(box_public_pem=appliance["key"])


@pytest.mark.parametrize("mgmt", ["", "not-an-ip", "127.0.0.1", DATA])
def test_management_address_left_out_when_unusable_or_the_same_role(appliance: dict, monkeypatch: pytest.MonkeyPatch, mgmt: str) -> None:
    monkeypatch.setattr(config, "SWG_MGMT_IP", mgmt)
    doc = json.loads(agent_package.linux_appliance_address_bytes())
    assert doc == {"version": 1, "data_address": DATA}


def test_ipv6_data_address(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", "2001:db8::79")
    monkeypatch.setattr(config, "SWG_MGMT_IP", "")
    assert json.loads(agent_package.linux_appliance_address_bytes())["data_address"] == "2001:db8::79"


# --- generic .deb + pin file, and the per-appliance .deb ------------------------------------------


def test_linux_bundle_carries_the_generic_deb_the_pin_file_and_a_per_appliance_deb(appliance: dict) -> None:
    files = _zip(agent_package.build_linux_agent_zip_bytes(box_public_pem=appliance["key"])[0])
    assert files["amastan-agent_1.2.0_amd64.deb"] == appliance["generic"]  # generic, as published
    assert files["README.md"] == b"guide\n"
    per = files["per-appliance/amastan-agent_1.2.0_amd64.deb"]
    members = data_members(per)
    for name in BUNDLE:
        m = members[f"./usr/share/amastan-agent/bundle/{name}"]
        assert (m.mode, m.uid, m.gid, m.uname, m.gname) == (0o644, 0, 0, "root", "root")
        assert data_file(per, f"./usr/share/amastan-agent/bundle/{name}") == files[name]
    for d in ("./usr/share", "./usr/share/amastan-agent", "./usr/share/amastan-agent/bundle"):  # tarfile drops the "/"
        assert members[d].isdir() and members[d].mode == 0o755 and members[d].uid == 0
    assert "./usr/bin/amastan-agent" in members
    # The control part (Package, Version, maintainer scripts) is the generic package's.
    assert dict(read_ar(per))["control.tar.xz"] == dict(read_ar(appliance["generic"]))["control.tar.xz"]


def test_per_appliance_deb_is_reproducible(appliance: dict) -> None:
    from sidecar.app.pilot import debpack

    pin = {name: name.encode() for name in BUNDLE}
    assert debpack.add_bundle(appliance["generic"], pin) == debpack.add_bundle(appliance["generic"], pin)


def test_a_deb_that_already_carries_a_pin_is_refused(appliance: dict) -> None:
    from sidecar.app.pilot import debpack

    planted = make_deb(extra=[("./usr/share/", None, 0o755), ("./usr/share/amastan-agent/", None, 0o755),
                              ("./usr/share/amastan-agent/bundle/", None, 0o755),
                              ("./usr/share/amastan-agent/bundle/ca.crt", b"other", 0o644)])
    with pytest.raises(ValueError, match="already carries"):
        debpack.add_bundle(planted, {name: b"x" for name in BUNDLE})


def test_a_file_that_is_not_the_agent_package_is_not_shipped_as_one(appliance: dict) -> None:
    (appliance["pkg"] / "amastan-agent_1.3.0_amd64.deb").write_bytes(make_deb("1.3.0", package="something-else"))
    (appliance["pkg"] / "amastan-agent_1.4.0_amd64.deb").write_bytes(make_deb("1.4.1"))
    files = _zip(agent_package.build_linux_agent_zip_bytes(box_public_pem=appliance["key"])[0])
    assert not any(n.startswith("per-appliance/amastan-agent_1.3") or n.startswith("per-appliance/amastan-agent_1.4") for n in files)


def test_dpkg_reads_the_per_appliance_deb(appliance: dict, tmp_path: Path) -> None:
    if shutil.which("dpkg-deb") is None:
        pytest.skip("dpkg-deb not on this host")
    files = _zip(agent_package.build_linux_agent_zip_bytes(box_public_pem=appliance["key"])[0])
    path = tmp_path / "per.deb"
    path.write_bytes(files["per-appliance/amastan-agent_1.2.0_amd64.deb"])
    listing = subprocess.run(["dpkg-deb", "-c", str(path)], check=True, capture_output=True, text=True).stdout
    assert "./usr/share/amastan-agent/bundle/appliance-address.json" in listing
    assert subprocess.run(["dpkg-deb", "-f", str(path), "Version"], check=True, capture_output=True, text=True).stdout.strip() == "1.2.0"


# --- self-update: the signed row, for Linux PCs only ----------------------------------------------


@pytest.mark.asyncio
async def test_linux_pc_is_offered_the_signed_agent_row(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import agent_update

    _mock_box_identity(monkeypatch)
    (appliance["pkg"] / "amastan-agent_1.1.0_amd64.deb").write_bytes(make_deb("1.1.0"))
    (appliance["pkg"] / "amastan-agent_1.10.0_arm64.deb").write_bytes(make_deb("1.10.0", "arm64"))
    row = await agent_update.linux_update_row({"os": "linux", "arch": "amd64"})
    assert row is not None
    assert row["id"] == "amastan-agent" and row["version"] == "1.2.0"
    assert row["url"] == "/pilot/packages/amastan-agent/1.2.0_amd64"
    served = agent_update.package_file("1.2.0", "amd64")
    assert served is not None
    assert row["sha256"] == hashlib.sha256(served.read_bytes()).hexdigest()
    assert "./usr/share/amastan-agent/bundle/appliance-address.json" in data_members(served.read_bytes())
    assert await agent_update.linux_update_row({"os": "windows", "arch": "amd64"}) is None
    assert await agent_update.linux_update_row({}) is None
    # Round 2: a PC that has not said its architecture is offered nothing (never a guessed amd64).
    assert await agent_update.linux_update_row({"os": "linux"}) is None
    assert await agent_update.linux_update_row({"os": "linux", "arch": "riscv64"}) is None


@pytest.mark.asyncio
async def test_each_architecture_gets_its_own_package_and_never_the_other(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import agent_update, debpack

    _mock_box_identity(monkeypatch)
    (appliance["pkg"] / "amastan-agent_1.10.0_arm64.deb").write_bytes(make_deb("1.10.0", "arm64"))
    arm = await agent_update.linux_update_row({"os": "linux", "arch": "arm64"})
    amd = await agent_update.linux_update_row({"os": "linux", "arch": "amd64"})
    assert arm is not None and amd is not None
    assert (arm["version"], arm["url"]) == ("1.10.0", "/pilot/packages/amastan-agent/1.10.0_arm64")
    assert (amd["version"], amd["url"]) == ("1.2.0", "/pilot/packages/amastan-agent/1.2.0_amd64")
    arm_file = agent_update.package_file("1.10.0", "arm64")
    amd_file = agent_update.package_file("1.2.0", "amd64")
    assert debpack.read_control(arm_file.read_bytes())["Architecture"] == "arm64"
    assert debpack.read_control(amd_file.read_bytes())["Architecture"] == "amd64"
    assert arm["sha256"] == hashlib.sha256(arm_file.read_bytes()).hexdigest()
    assert amd["sha256"] == hashlib.sha256(amd_file.read_bytes()).hexdigest()
    # Only the other architecture's package on the box: nothing is offered.
    (appliance["pkg"] / "amastan-agent_1.2.0_amd64.deb").unlink()
    assert await agent_update.linux_update_row({"os": "linux", "arch": "amd64"}) is None
    assert (await agent_update.linux_update_row({"os": "linux", "arch": "arm64"}))["version"] == "1.10.0"
    (appliance["pkg"] / "amastan-agent_1.2.0_amd64.deb").write_bytes(make_deb("1.2.0"))
    (appliance["pkg"] / "amastan-agent_1.10.0_arm64.deb").unlink()
    assert await agent_update.linux_update_row({"os": "linux", "arch": "arm64"}) is None
    # The route serves each architecture's own file, and no cross-architecture name.
    _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "linux", "arch": "amd64"})
    tls = _client(config.SIDECAR_PILOT_TLS_PORT)
    r = tls.get(amd["url"])
    assert r.status_code == 200 and debpack.read_control(r.content)["Architecture"] == "amd64"
    assert tls.get("/pilot/packages/amastan-agent/1.2.0_arm64").status_code == 404
    assert tls.get("/pilot/packages/amastan-agent/1.2.0").status_code == 404


class _Endpoints:
    def __init__(self, doc: dict) -> None:
        self.doc = doc

    async def find_one(self, _query):
        return dict(self.doc)

    async def update_one(self, _query, update):
        self.doc.update(update.get("$set") or {})


@pytest.mark.parametrize(("sent", "stored"), [("arm64", "arm64"), ("amd64", "amd64"), ("ARM64", None), ("x86_64; rm", None)])
def test_ack_records_the_pcs_architecture(monkeypatch: pytest.MonkeyPatch, sent: str, stored: str | None) -> None:
    from sidecar.app import main as app_main
    from sidecar.app.pilot.routes import get_pilot_device

    coll = _Endpoints({"device_id": "dev-1", "tenant_id": "global", "status": "active", "os": "linux"})
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: coll)
    monkeypatch.setattr(config, "PILOT_HTTP_STRICT", False)
    app_main.app.dependency_overrides[get_pilot_device] = lambda: {"device_id": "dev-1", "tenant_id": "global"}
    try:
        r = TestClient(app_main.app, base_url=f"http://testserver:{config.SIDECAR_PILOT_TLS_PORT}").post(
            "/pilot/desired-state/ack",
            json={"applied_version": 3, "appliance_pin": "pinned", "arch": sent},
            headers={"Authorization": "Bearer aaa.bbb.ccc"},
        )
    finally:
        app_main.app.dependency_overrides.pop(get_pilot_device, None)
    assert r.status_code == 200, r.text
    assert coll.doc.get("arch") == stored


@pytest.mark.asyncio
async def test_no_row_until_released_or_without_the_box_key(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import agent_update

    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(side_effect=RuntimeError("Mongo down")))
    assert await agent_update.linux_update_row({"os": "linux"}) is None
    _mock_box_identity(monkeypatch)
    monkeypatch.delenv(RELEASE_FLAG)
    assert await agent_update.linux_update_row({"os": "linux"}) is None


@pytest.mark.asyncio
async def test_desired_state_of_a_linux_pc_carries_the_signed_agent_row(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import desired_state as ds
    from sidecar.app.pilot import software_signing as sw
    from sidecar.tests.test_pilot_software_signing import _box, _deps, _verify

    box = _box()
    _deps(monkeypatch, box)

    class _Coll:
        def __init__(self, os_name: str) -> None:
            self.os_name = os_name

        async def find_one(self, _q):
            return {"device_id": "dev-1", "tenant_id": "global", "os": self.os_name, "arch": "amd64"}

    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: _Coll("linux"))
    body = await ds.build_desired_state("global", "dev-1")
    rows = [r for r in body["software"]["available"] if r["id"] == "amastan-agent"]
    assert len(rows) == 1
    # W7 row 14 (CTO Q2): the OS-bound form only, bound to linux/deb/amd64; no legacy form.
    assert (rows[0]["os"], rows[0]["format"], rows[0]["arch"]) == ("linux", "deb", "amd64")
    _verify(box, sw.software_message_v3(rows[0]), rows[0]["signature_v3"])
    assert "signature" not in rows[0] and "signature_v2" not in rows[0]
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: _Coll("windows"))
    body = await ds.build_desired_state("global", "dev-1")
    assert not [r for r in body["software"]["available"] if r["id"] == "amastan-agent"]


# --- round 3: the Windows catalogue is never offered to a Linux PC -------------------------------


@pytest.mark.asyncio
async def test_linux_pc_is_never_offered_windows_catalogue_rows(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pack review P2: the browser catalogue is Windows installers (.msi) only; a Linux PC got its
    signed rows and downloaded each one every tick, then refused it (not_a_deb)."""
    from sidecar.app.pilot import desired_state as ds
    from sidecar.tests.test_pilot_software_signing import _box, _deps

    _deps(monkeypatch, _box())  # deploy: chrome assigned, firefox available (Windows MSI rows)

    class _Coll:
        def __init__(self, os_name: str) -> None:
            self.os_name = os_name

        async def find_one(self, _q):
            return {"device_id": "dev-1", "tenant_id": "global", "os": self.os_name, "arch": "amd64"}

    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: _Coll("linux"))
    body = await ds.build_desired_state("global", "dev-1")
    assert body["software"]["browsers"] == []
    assert [r["id"] for r in body["software"]["available"]] == ["amastan-agent"]
    # A Windows PC keeps its catalogue rows, unchanged.
    monkeypatch.setattr("sidecar.app.database.authenticated_collection", lambda _name: _Coll("windows"))
    body = await ds.build_desired_state("global", "dev-1")
    assert [r["id"] for r in body["software"]["browsers"]] == ["chrome"]
    assert [r["id"] for r in body["software"]["available"]] == ["firefox"]


# --- the package route: data TLS listener only ----------------------------------------------------


def _recorded(monkeypatch: pytest.MonkeyPatch, doc: dict | None) -> None:
    """The endpoint record of the device the request authenticates as (dev-1)."""
    monkeypatch.setattr("sidecar.app.pilot.store.get_endpoint", AsyncMock(return_value=doc))


def _client(port: int) -> TestClient:
    from sidecar.app.browser_catalog.routes import pilot_router
    from sidecar.app.pilot.routes import get_pilot_device

    app = FastAPI()
    app.include_router(pilot_router)
    app.dependency_overrides[get_pilot_device] = lambda: {"device_id": "dev-1", "tenant_id": "global"}
    return TestClient(app, base_url=f"http://testserver:{port}")


@pytest.mark.asyncio
async def test_agent_package_served_on_the_tls_listener_only(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import agent_update

    _mock_box_identity(monkeypatch)
    _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "linux", "arch": "amd64"})
    row = await agent_update.linux_update_row({"os": "linux", "arch": "amd64"})
    assert row is not None
    tls = _client(config.SIDECAR_PILOT_TLS_PORT).get(row["url"])
    assert tls.status_code == 200, tls.text
    assert hashlib.sha256(tls.content).hexdigest() == row["sha256"]
    for port in (config.SIDECAR_DATA_PLANE_PORT, 8000):
        r = _client(port).get(row["url"])
        assert r.status_code == 404, (port, r.status_code)
    assert _client(config.SIDECAR_PILOT_TLS_PORT).get("/pilot/packages/amastan-agent/9.9.9").status_code == 404
    assert _client(config.SIDECAR_PILOT_TLS_PORT).get("/pilot/packages/amastan-agent/..%2f..%2fetc").status_code == 404
    monkeypatch.delenv(RELEASE_FLAG)
    assert _client(config.SIDECAR_PILOT_TLS_PORT).get(row["url"]).status_code == 404


@pytest.mark.asyncio
async def test_agent_package_served_only_for_the_callers_recorded_architecture(appliance: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pack review P4: the download is bound to the architecture the caller's ack recorded, as the
    offer is: any other device-authenticated client gets 404, never the package."""
    from sidecar.app.pilot import agent_update

    _mock_box_identity(monkeypatch)
    (appliance["pkg"] / "amastan-agent_1.2.0_arm64.deb").write_bytes(make_deb("1.2.0", "arm64"))
    amd = await agent_update.linux_update_row({"os": "linux", "arch": "amd64"})
    arm = await agent_update.linux_update_row({"os": "linux", "arch": "arm64"})
    assert amd is not None and arm is not None
    tls = _client(config.SIDECAR_PILOT_TLS_PORT)
    _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "linux", "arch": "amd64"})
    assert tls.get(amd["url"]).status_code == 200
    assert tls.get(arm["url"]).status_code == 404
    _recorded(monkeypatch, {"device_id": "dev-1", "tenant_id": "global", "os": "linux", "arch": "arm64"})
    assert tls.get(arm["url"]).status_code == 200
    assert tls.get(amd["url"]).status_code == 404
    for doc in (
        {"device_id": "dev-1", "tenant_id": "global", "os": "linux"},  # no architecture recorded
        {"device_id": "dev-1", "tenant_id": "global", "os": "windows", "arch": "amd64"},
        None,
    ):
        _recorded(monkeypatch, doc)
        assert tls.get(amd["url"]).status_code == 404, doc

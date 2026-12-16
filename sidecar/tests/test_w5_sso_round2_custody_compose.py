"""W5-SSO round 2: keytab custody 0640/2750 group G + compose group_add contract."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app.identity import kerberos_keytab as kt

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GID = "10006"


def test_write_idp_keytab_mode_0640_inherits_dir_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    kdir = tmp_path / "kerberos"
    gid = os.getgid()
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(kdir / "idp.keytab"))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", gid)
    raw = b"\x05\x02" + b"\x00" * 32
    meta = kt.write_idp_keytab(raw, spn=None)
    assert meta.mode == "0640"
    st = Path(config_mod.SWG_KERBEROS_IDP_KEYTAB_PATH).stat()
    assert (st.st_mode & 0o777) == 0o640
    assert st.st_gid == gid
    dst = kdir.stat()
    assert (dst.st_mode & 0o7777) == 0o2750
    assert dst.st_gid == gid
    assert meta.custody_ok is True


def test_custody_refuses_0600_0644_and_wrong_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    kdir = tmp_path / "kerberos"
    kdir.mkdir(mode=0o2750)
    gid = os.getgid()
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(kdir / "idp.keytab"))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", gid)
    path = kdir / "idp.keytab"

    path.write_bytes(b"\x05\x02" + b"\x00" * 8)
    path.chmod(0o600)
    bad = kt.check_keytab_custody(expected_gid=gid)
    assert bad["ok"] is False
    assert "0600" in bad["detail"] or any("0600" in f for f in bad["faults"])

    path.chmod(0o644)
    bad2 = kt.check_keytab_custody(expected_gid=gid)
    assert bad2["ok"] is False
    assert "0644" in bad2["detail"] or any("0644" in f for f in bad2["faults"]) or "world" in bad2["detail"]

    path.chmod(0o640)
    wrong = kt.check_keytab_custody(expected_gid=gid + 1 if gid != 0 else 65533)
    assert wrong["ok"] is False
    assert any("group" in f for f in wrong["faults"])


def _service_block(text: str, name: str) -> str:
    """Return the YAML block for ``name:`` at the services indent (two spaces)."""
    m = re.search(rf"(?m)^  {re.escape(name)}:\n", text)
    assert m, f"service {name} missing"
    start = m.end()
    nxt = re.search(r"(?m)^  [A-Za-z0-9_-]+:\n", text[start:])
    end = start + nxt.start() if nxt else len(text)
    return text[start:end]


def test_compose_keycloak_group_add_matches_sidecar_gid():
    """Every layout that mounts the kerberos dir: Keycloak has group_add G; writers mount rw."""
    base = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    lab = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")

    # The lab file is an overlay on docker-compose.yml: Keycloak gets G from the base entry. Compose
    # concatenates group_add lists across files, so repeating G in the overlay made the merged config
    # invalid ("group_add items at 0 and 1 are equal", fckalbo CI compose locks). Exactly one G after merge.
    lab_kc = _service_block(lab, "keycloak")
    assert not [ln for ln in lab_kc.splitlines() if ln.strip().startswith("group_add:")], (
        "lab keycloak overlay must not repeat the base group_add"
    )
    base_kc = _service_block(base, "keycloak")
    merged_g = [
        ln for ln in (base_kc + "\n" + lab_kc).splitlines() if "SWG_KERBEROS_GID" in ln and ln.strip().startswith("-")
    ]
    assert len(merged_g) == 1, merged_g

    for label, text, svc in (
        ("base keycloak", base, "keycloak"),
        ("base sidecar", base, "sidecar"),
        ("base sidecar-a", base, "sidecar-a"),
        ("base sidecar-b", base, "sidecar-b"),
    ):
        block = _service_block(text, svc)
        if "keycloak" in svc or svc == "sidecar" or svc.startswith("sidecar-"):
            if svc == "keycloak" or svc == "sidecar" or "amastan/kerberos" in block or "SWG_KERBEROS" in block:
                assert "group_add" in block, label
                assert "SWG_KERBEROS_GID" in block or DEFAULT_GID in block, label

    # Base keycloak + single sidecar mount the dir; lab adds mounts for a/b + keycloak.
    assert "amastan/kerberos" in _service_block(base, "keycloak") or "SWG_KERBEROS_DIR" in _service_block(
        base, "keycloak"
    )
    assert "SWG_KERBEROS" in _service_block(base, "sidecar") or "amastan/kerberos" in _service_block(base, "sidecar")
    assert "amastan/kerberos" in _service_block(lab, "keycloak")
    for name in ("sidecar-a", "sidecar-b"):
        block = _service_block(lab, name)
        assert "amastan/kerberos" in block
        assert ":ro" not in [p for p in block.splitlines() if "kerberos" in p][0]

    # Built appliances (Lite/Community) run scripts/release/lib-community-compose.sh: docker-compose.yml +
    # compose/community/*.yml, never the lab file. The console sidecars there must mount the same host dir
    # keycloak reads, read-write, or an uploaded keytab stays inside the container (proof33 reading; rendered
    # with `docker compose config`: sidecar-a had no kerberos mount before this fix).
    mount = "- ${SWG_KERBEROS_DIR:-/var/lib/amastan/kerberos}:/var/lib/amastan/kerberos"
    for name in ("sidecar-a", "sidecar-b"):
        lines = [ln.strip() for ln in _service_block(base, name).splitlines() if "kerberos" in ln and ln.strip().startswith("- ")]
        assert mount in lines, (name, lines)
    community = ROOT / "compose/community"
    for f in sorted(community.glob("*.yml")):
        text = f.read_text(encoding="utf-8")
        for name in ("sidecar-a", "sidecar-b"):
            if f"\n  {name}:\n" not in text:
                continue
            block = _service_block(text, name)
            assert "volumes: !override" not in block and "volumes: !reset" not in block, (
                f"{f.name} {name} would drop the base keytab mount"
            )

    for name in ("sidecar-c", "sidecar-d"):
        block = _service_block(base, name)
        assert "kerberos" not in block, name

    # compose/layout/*.yml do not add their own kerberos mounts (inherit base).
    for layout in ("compose/layout/lite.yml", "compose/layout/standard.yml"):
        text = (ROOT / layout).read_text(encoding="utf-8")
        assert "kerberos" not in text, layout


def test_sso_off_does_not_write_kerberos_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Compose may keep the mount; product must not mkdir/write while SSO is off."""
    kdir = tmp_path / "kerberos-absent"
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(kdir / "idp.keytab"))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", os.getgid())
    meta = kt.read_keytab_meta()
    assert meta.present is False
    assert not kdir.exists()

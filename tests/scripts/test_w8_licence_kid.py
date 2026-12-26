"""W8 LICENCE KID (CTO ruling): the founder's licence key is kid amastan-2026-2.

- The Community pack render trusts one key file: sidecar-a is the only licence reader, and both
  SWG_LICENSE_PUBLIC_KEY_PATH (the unsealed fallback) and the mount over /config/license/vendor_ed25519.pub
  name keyring/amastan-2026-2.pub. The keyring directory itself is staged to hold only that file on a
  Community image (tests/productization/image/test_stage_licence_keyring.sh and
  test_scan_image_licence_keyring.sh). Business and Company render as this pack
  (appliance-cli stackenv.DeployPackFromWizard).
- The Lite pack render is unchanged: it still names amastan-2026-1 (Lite frozen; FINDING LITE-OLD-KID).
- The vendor tool mints under amastan-2026-2 unless --kid says otherwise.

Renders are ``docker compose config`` only (never ``up``), in a temporary project directory.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

FOUNDER_KID = "amastan-2026-2"
LITE_KID = "amastan-2026-1"
KEYRING = "/config/license/keyring"
VENDOR_PATH = "/config/license/vendor_ed25519.pub"
TOOL = ROOT / "tools" / "vendor-licensing" / "amastan_license.py"


def _render(pack: str) -> dict:
    assert shutil.which("docker"), "docker is required for the licence render tests"
    import compose_config_test as cct

    env = cct.build_compose_test_env(fixture_dir=cct.render_goblin_fixture_dir())
    env.update({"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"})
    for k in ("SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT"):
        env.pop(k, None)
    env.update(cct.pack_sku_mem_limits(pack))
    return cct.run_compose_config_in_temp_project(cct.compose_argv_with_env_file(cct.appliance_pack_argv(pack, env)), env)


def _licence_readers(rendered: dict) -> dict[str, tuple[dict[str, str], dict[str, str]]]:
    """Per service: its licence key env and its bind mounts under /config/license (target -> source)."""
    out: dict[str, tuple[dict[str, str], dict[str, str]]] = {}
    for name, svc in (rendered.get("services") or {}).items():
        env = svc.get("environment") or {}
        keys = {k: str(v) for k, v in env.items() if k in ("SWG_LICENSE_PUBLIC_KEY_PATH", "SWG_LICENSE_KEYRING_DIR")}
        binds = {
            str(v.get("target")): str(v.get("source"))
            for v in svc.get("volumes") or []
            if isinstance(v, dict) and v.get("type") == "bind" and str(v.get("target", "")).startswith("/config/license")
        }
        if keys or binds:
            out[name] = (keys, binds)
    return out


@pytest.fixture(scope="module")
def community() -> dict:
    return _render("community")


@pytest.fixture(scope="module")
def lite() -> dict:
    return _render("lite")


def _assert_one_key(rendered: dict, kid: str) -> None:
    readers = _licence_readers(rendered)
    assert list(readers) == ["sidecar-a"], f"licence readers: {sorted(readers)}"
    keys, binds = readers["sidecar-a"]
    assert keys == {"SWG_LICENSE_PUBLIC_KEY_PATH": f"{KEYRING}/{kid}.pub", "SWG_LICENSE_KEYRING_DIR": KEYRING}
    assert set(binds) == {KEYRING, VENDOR_PATH}, f"licence mounts: {binds}"
    assert binds[KEYRING].endswith("/config/license/keyring"), binds[KEYRING]
    assert binds[VENDOR_PATH].endswith(f"/config/license/keyring/{kid}.pub"), binds[VENDOR_PATH]


def test_the_community_render_trusts_only_the_founder_key(community: dict) -> None:
    _assert_one_key(community, FOUNDER_KID)


def test_the_lite_render_keeps_its_key(lite: dict) -> None:
    _assert_one_key(lite, LITE_KID)


def _tool():
    spec = importlib.util.spec_from_file_location("amastan_license_w8", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _kid_of(token: str) -> str:
    hdr = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(hdr + "=" * (-len(hdr) % 4)))["kid"]


def _mint(tmp_path: Path, capsys, *extra: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pem = tmp_path / "fixture.pem"
    pem.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pem.chmod(0o600)
    rc = _tool().main(["mint", "--key", str(pem), "--ledger", str(tmp_path / "ledger.jsonl"), "--customer", "Exemple SARL",
                       "--customer-id", "cus-0001", "--pack", "business-100", *extra])
    assert rc == 0
    return capsys.readouterr().out.strip()


def test_the_vendor_tool_mints_under_the_founder_kid_by_default(tmp_path: Path, capsys) -> None:
    assert _kid_of(_mint(tmp_path, capsys)) == FOUNDER_KID


def test_the_vendor_tool_still_takes_an_explicit_kid(tmp_path: Path, capsys) -> None:
    assert _kid_of(_mint(tmp_path, capsys, "--kid", LITE_KID)) == LITE_KID

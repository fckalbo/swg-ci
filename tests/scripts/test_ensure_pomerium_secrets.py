"""ensure-pomerium-secrets.sh: mint once per box; rotate; never print secrets."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/appliance/ensure-pomerium-secrets.sh"
BASH = shutil.which("bash")


@pytest.fixture
def work(tmp_path: Path) -> Path:
    root = tmp_path / "box"
    (root / "scripts/appliance").mkdir(parents=True)
    shutil.copy(SCRIPT, root / "scripts/appliance" / SCRIPT.name)
    return root


def _run(root: Path, *args: str, env: dict | None = None) -> subprocess.CompletedProcess[str]:
    e = {**os.environ, "SWG_ROOT": str(root)}
    if env:
        e.update(env)
    return subprocess.run(
        [BASH, str(root / "scripts/appliance" / SCRIPT.name), *args],
        cwd=root,
        env=e,
        capture_output=True,
        text=True,
        check=False,
    )


def _read_secrets(root: Path) -> dict[str, str]:
    d = root / "config/pomerium/secrets"
    return {
        name: (d / name).read_text(encoding="utf-8").strip()
        for name in ("shared_secret", "cookie_secret", "oidc_client_secret")
    }


def test_ensure_mints_once_and_is_idempotent(work: Path) -> None:
    first = _run(work)
    assert first.returncode == 0, first.stderr + first.stdout
    secrets = _read_secrets(work)
    assert len(secrets["shared_secret"]) >= 32
    assert len(secrets["cookie_secret"]) >= 32
    assert len(secrets["oidc_client_secret"]) >= 32
    for name in ("shared_secret", "cookie_secret", "oidc_client_secret"):
        mode = stat.S_IMODE((work / "config/pomerium/secrets" / name).stat().st_mode)
        assert mode == 0o600
    # Legacy compose path kept in sync
    legacy = work / "config/pomerium/oidc-client-secret"
    assert legacy.is_file()
    assert legacy.read_text(encoding="utf-8").strip() == secrets["oidc_client_secret"]
    assert secrets["shared_secret"] != secrets["cookie_secret"]
    assert secrets["shared_secret"] != secrets["oidc_client_secret"]

    second = _run(work)
    assert second.returncode == 0, second.stderr + second.stdout
    assert _read_secrets(work) == secrets
    # Never print the secret material
    blob = first.stdout + first.stderr + second.stdout + second.stderr
    for v in secrets.values():
        assert v not in blob


def test_two_boxes_get_different_values(tmp_path: Path) -> None:
    values = []
    for name in ("box-a", "box-b"):
        root = tmp_path / name
        (root / "scripts/appliance").mkdir(parents=True)
        shutil.copy(SCRIPT, root / "scripts/appliance" / SCRIPT.name)
        r = _run(root)
        assert r.returncode == 0, r.stderr
        values.append(_read_secrets(root))
    assert values[0] != values[1]
    for key in ("shared_secret", "cookie_secret", "oidc_client_secret"):
        assert values[0][key] != values[1][key]


def test_rotate_replaces_all_secrets(work: Path) -> None:
    assert _run(work).returncode == 0
    before = _read_secrets(work)
    rotated = _run(work, "--rotate")
    assert rotated.returncode == 0, rotated.stderr + rotated.stdout
    after = _read_secrets(work)
    for key in before:
        assert after[key] != before[key]
    for v in list(before.values()) + list(after.values()):
        assert v not in (rotated.stdout + rotated.stderr)

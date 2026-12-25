"""W11 A35: the role table of every production-shaped app, not only the test app.

On a box ``GET /api/user/permissions`` answers 503 when the app that box mounts has a route the table
cannot classify. The pinned snapshot is the default test app, so this test builds each production shape
in a fresh interpreter with a minimal environment (``env -i`` style: nothing inherited) by running
``python -m sidecar.app.role_table``:

* nothing set (the snapshot itself);
* ``ENVIRONMENT=production``; ``SWG_APPLIANCE_MODE=1``;
* each ``SWG_SIDECAR_ROLE`` of ``sidecar_role.py`` (the compose files use a subset, checked here);
* each compose role with ``ENVIRONMENT=production`` and ``SWG_APPLIANCE_MODE=1`` together, as on a box.

For each shape: exit 0 (nothing unclassified); every row equals the snapshot row with the same
(method, path), so the rows are a subset; each gate passes the same roles. A row may differ only where the
snapshot marks it ``config``; the test names those. The rows present are exactly those of the router
groups the role mounts (``sidecar_role.mounts_group``) plus the app's own routes, so a shape that did
not take effect fails too.

A production shape that serves sign-in needs ``ADMIN_PASSWORD_HASH`` at import (``main.py:150`` ->
``config.py:1316``, F-131). The test gives it a bcrypt hash of a random password made for the run (never
printed); nothing else is set, no network or store is reached.
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

import bcrypt
import pytest
from fastapi import FastAPI

from sidecar.app import main as app_main
from sidecar.app import role_table
from sidecar.app import sidecar_role

REPO = Path(__file__).resolve().parents[2]
SNAPSHOT = Path(__file__).resolve().parent / "fixtures" / "role_table_snapshot.json"
COMPOSE_GLOBS = ("docker-compose*.yml", "compose/**/*.yml")
_ROLE_IN_COMPOSE = re.compile(r"SWG_SIDECAR_ROLE\s*[=:]\s*[\"']?([A-Za-z_]+)")


def _compose_roles() -> set[str]:
    found: set[str] = set()
    for pattern in COMPOSE_GLOBS:
        for path in REPO.glob(pattern):
            found |= {m.group(1).lower() for m in _ROLE_IN_COMPOSE.finditer(path.read_text(encoding="utf-8"))}
    return found


def _shapes() -> dict[str, dict[str, str]]:
    shapes: dict[str, dict[str, str]] = {
        "default": {},
        "environment-production": {"ENVIRONMENT": "production"},
        "appliance-mode": {"SWG_APPLIANCE_MODE": "1"},
    }
    for role in sorted(sidecar_role._VALID):
        shapes[f"sidecar-role-{role}"] = {"SWG_SIDECAR_ROLE": role}
    for role in sorted(_compose_roles()):
        shapes[f"box-production-appliance-{role}"] = {
            "ENVIRONMENT": "production",
            "SWG_APPLIANCE_MODE": "1",
            "SWG_SIDECAR_ROLE": role,
        }
    return shapes


SHAPES = _shapes()


def test_the_compose_roles_are_valid_roles_and_each_has_a_shape() -> None:
    roles = _compose_roles()
    assert roles, f"no SWG_SIDECAR_ROLE found in {COMPOSE_GLOBS} under {REPO}"
    assert roles <= set(sidecar_role._VALID), roles - set(sidecar_role._VALID)
    for role in roles:
        assert f"sidecar-role-{role}" in SHAPES and f"box-production-appliance-{role}" in SHAPES


def _role_of(extra: dict[str, str]) -> str:
    return sidecar_role.normalize_role(extra.get("SWG_SIDECAR_ROLE", ""))


def _run_shape(extra: dict[str, str], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    home = tmp_path / "home"
    home.mkdir()
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "TMPDIR": str(tmp_path),
        "PYTHONPATH": str(REPO),
        "PYTHONDONTWRITEBYTECODE": "1",
        **extra,
    }
    if extra.get("ENVIRONMENT") == "production" and sidecar_role.mounts_group("control", _role_of(extra)):
        throwaway = secrets.token_urlsafe(24).encode("utf-8")
        env["ADMIN_PASSWORD_HASH"] = bcrypt.hashpw(throwaway, bcrypt.gensalt(rounds=4)).decode("utf-8")
    return subprocess.run(
        [sys.executable, "-m", "sidecar.app.role_table"],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )


def _keys_by_group() -> dict[tuple[str, str], set[str]]:
    """(method, path) -> the router groups that hold it, each router mounted the way main.py mounts it."""
    out: dict[tuple[str, str], set[str]] = {}
    for group, router in app_main.ROUTER_GROUPS:
        probe = FastAPI()
        probe.include_router(router)
        for method, path, _dep, _ep in role_table.iter_api_routes(probe):
            out.setdefault((method, path), set()).add(group)
    return out


def _rows_by_key(table: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(r["method"], r["path"]): r for r in table["rows"]}


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_every_production_shape_classifies_every_route_like_the_snapshot(shape: str, tmp_path: Path) -> None:
    extra = SHAPES[shape]
    proc = _run_shape(extra, tmp_path)
    assert proc.returncode == 0, (
        f"{shape} {extra}: python -m sidecar.app.role_table exited {proc.returncode} "
        f"(a route the table cannot classify answers 503 on such a box):\n{proc.stderr[-3000:]}"
    )
    try:
        table = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{shape}: stdout is not the table JSON: {proc.stdout[:400]!r}") from exc
    pinned = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    assert table["schema"] == pinned["schema"]
    if not extra:  # nothing set: the pinned snapshot, byte for byte (it does not hang on a developer's env)
        assert proc.stdout == SNAPSHOT.read_text(encoding="utf-8")

    old, new = _rows_by_key(pinned), _rows_by_key(table)
    extra_rows = sorted(set(new) - set(old))
    assert not extra_rows, f"{shape}: rows that the snapshot does not have: {extra_rows}"
    differ = sorted(k for k in new if new[k] != old[k])
    config_differ = [k for k in differ if old[k]["check"] == "config"]
    wrong = [f"{k}: snapshot {old[k]} / {shape} {new[k]}" for k in differ if k not in config_differ]
    assert not wrong, f"{shape}: rows that differ from the snapshot:\n" + "\n".join(wrong)
    for gate, roles in table["gate_roles"].items():
        assert pinned["gate_roles"].get(gate) == roles, (shape, gate, roles)

    # The shape took effect: exactly the routes of the groups this role mounts, plus the app's own.
    role = _role_of(extra)
    groups = _keys_by_group()
    expected = {k for k in old if k not in groups or any(sidecar_role.mounts_group(g, role) for g in groups[k])}
    missing = sorted(expected - set(new))
    missing_config = [k for k in missing if old[k]["check"] == "config"]
    assert [k for k in missing if k not in missing_config] == [], f"{shape} ({role}): routes not mounted"
    unexpected = sorted(set(new) - expected)
    assert not unexpected, f"{shape} ({role}): routes of groups this role does not mount: {unexpected}"
    print(
        f"role-table shape {shape}: role {role}, {len(new)} of {len(old)} rows, every row as in the snapshot; "
        f"config rows absent {[f'{m} {p}' for m, p in missing_config]}; "
        f"config rows that differ {[f'{m} {p}' for m, p in config_differ]}"
    )

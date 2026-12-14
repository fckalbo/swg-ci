"""Production config guards (PR-3 / B-015, B-018, B-020, B-027).

B-020 (ADMIN_PASSWORD_HASH) runs from the admin-serving sidecar startup path
(``assert_admin_surface_config`` via ``main:app``), not at ``app.config`` import —
content workers share that import and must not receive ADMIN_PASSWORD_HASH (DIAG 10C / F-131).
B-018 (ADMIN_ALLOW_BASIC_AUTH) stays at ``app.config`` import so classify/jobs sidecars
that skip the admin-surface call still refuse basic auth in production.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SIDECAR = REPO / "sidecar"


def _import_config(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    clean = os.environ.copy()
    clean.update(env)
    clean.pop("PYTHONPATH", None)
    return subprocess.run(
        [sys.executable, "-c", "from sidecar.app import config"],
        cwd=str(REPO),
        env=clean,
        capture_output=True,
        text=True,
    )


def _import_admin_main(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Load the gunicorn entry ``main:app`` (compose command for control sidecars)."""
    clean = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PYTHONPATH": str(SIDECAR),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    clean.update(env)
    # Ensure the admin-surface call runs (control mounts admin routes).
    clean.setdefault("SWG_SIDECAR_ROLE", "control")
    return subprocess.run(
        [sys.executable, "-c", "import main"],
        cwd=str(SIDECAR),
        env=clean,
        capture_output=True,
        text=True,
    )


def _prod_base_env() -> dict[str, str]:
    return {
        "ENVIRONMENT": "production",
        "DEV_MODE": "false",
        "METRICS_REQUIRE_AUTH": "true",
        "ADMIN_PASSWORD_HASH": "$2b$12$testhashforproductionguardchecks",
        "CLASSIFY_RATE_LIMIT_RPS": "100",
        "ADMIN_ALLOW_BASIC_AUTH": "false",
        "SWG_LICENSE_AUTO_ACTIVATE": "false",
    }


def test_production_environment_requires_metrics_auth() -> None:
    """ENVIRONMENT=production with METRICS_REQUIRE_AUTH=false fails at import."""
    env = _prod_base_env()
    env["METRICS_REQUIRE_AUTH"] = "false"
    result = _import_config(env)
    assert result.returncode != 0
    assert "METRICS_REQUIRE_AUTH" in (result.stderr + result.stdout)


def test_production_requires_explicit_admin_password_hash() -> None:
    """B-020: production without ADMIN_PASSWORD_HASH fails on admin sidecar startup."""
    env = _prod_base_env()
    env.pop("ADMIN_PASSWORD_HASH", None)
    # Shared config import must succeed (content workers); admin entry must still refuse.
    cfg = _import_config(env)
    assert cfg.returncode == 0, cfg.stderr + cfg.stdout
    result = _import_admin_main(env)
    assert result.returncode != 0
    assert "ADMIN_PASSWORD_HASH" in (result.stderr + result.stdout)


def test_production_rejects_dev_mode() -> None:
    """B-015: DEV_MODE=true with ENVIRONMENT=production fails at import."""
    env = _prod_base_env()
    env["DEV_MODE"] = "true"
    result = _import_config(env)
    assert result.returncode != 0
    assert "DEV_MODE" in (result.stderr + result.stdout)


def test_production_requires_classify_rate_limit() -> None:
    """B-027: CLASSIFY_RATE_LIMIT_RPS=0 fails in production."""
    env = _prod_base_env()
    env["CLASSIFY_RATE_LIMIT_RPS"] = "0"
    result = _import_config(env)
    assert result.returncode != 0
    assert "CLASSIFY_RATE_LIMIT_RPS" in (result.stderr + result.stdout)


def test_production_rejects_basic_auth() -> None:
    """B-018: ADMIN_ALLOW_BASIC_AUTH=true fails in production."""
    env = _prod_base_env()
    env["ADMIN_ALLOW_BASIC_AUTH"] = "true"
    result = _import_config(env)
    assert result.returncode != 0
    assert "ADMIN_ALLOW_BASIC_AUTH" in (result.stderr + result.stdout)


def test_production_valid_env_imports() -> None:
    """Sanity: hardened production env should import successfully."""
    result = _import_config(_prod_base_env())
    assert result.returncode == 0, result.stderr + result.stdout


def test_license_auto_activate_is_parsed_as_bool() -> None:
    """'false' must mean off (it used to be a truthy string); 'true' in production is still refused."""
    env = _prod_base_env()
    env["SWG_LICENSE_AUTO_ACTIVATE"] = "true"
    bad = _import_config(env)
    assert bad.returncode != 0 and "SWG_LICENSE_AUTO_ACTIVATE" in (bad.stderr + bad.stdout)

    env["SWG_LICENSE_AUTO_ACTIVATE"] = "false"
    ok = _import_config(env)
    assert ok.returncode == 0, ok.stderr

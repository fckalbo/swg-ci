"""F-069: /docs, /redoc and /openapi.json are off in production and on the appliance.

Every FastAPI app is built at import time, so each case imports the app module in a fresh
interpreter with its own environment (same pattern as test_config_production_hardening).

``test_every_fastapi_app_in_the_repo_is_covered`` scans the repo for ``FastAPI(`` calls: a new
app must either be added to ``_SIDECAR_APPS`` (and so be checked at runtime) or to
``_NOT_COVERED`` with a reason, so an app with docs cannot appear unnoticed.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_DOC_PATHS = ("/docs", "/redoc", "/openapi.json")

# FastAPI apps of the appliance sidecar image: module -> file that creates the app.
_SIDECAR_APPS = {
    "sidecar.app.main": "sidecar/app/main.py",
    "sidecar.app.dlp_worker_service": "sidecar/app/dlp_worker_service.py",
    "sidecar.app.dlp_engine_service": "sidecar/app/dlp_engine_service.py",
    "sidecar.app.saas_posture_worker_service": "sidecar/app/saas_posture_worker_service.py",
    "sidecar.app.mail_engine.service": "sidecar/app/mail_engine/service.py",
}

# Apps this task does not own (W1-C fix round 2). Each one is listed in the W1-C report as open.
_NOT_COVERED = {
    "ai-lite/app/main.py": "ai-lite image; not W1-C's file (report: open)",
    "host-agent/swg_host_agent/app.py": "host agent, Unix socket only; not W1-C's file (report: open)",
    "third_party/goblin/control/app.py": "third_party/goblin is read-only in Wave 1 (report: open)",
    "archive/repo-root/tmp-p4/main.py": "archive copy, not built into any image",
    "archive/repo-root/stray-source/main.py": "archive copy, not built into any image",
}

_SKIP_DIRS = {".git", "node_modules", "target", ".venv", "venv", "__pycache__", "tests"}

_PROBE = """
import importlib, json, sys
from fastapi.testclient import TestClient
mod = importlib.import_module(sys.argv[1])
client = TestClient(mod.app)  # no lifespan: no Redis / Mongo needed
print("STATUS=" + json.dumps({p: client.get(p).status_code for p in %r}))
""" % (_DOC_PATHS,)


def _prod_env() -> dict[str, str]:
    # Values the production config guards require (see test_config_production_hardening).
    return {
        "ENVIRONMENT": "production",
        "DEV_MODE": "false",
        "METRICS_REQUIRE_AUTH": "true",
        "ADMIN_PASSWORD_HASH": "$2b$12$testhashforproductionguardchecks",
        "CLASSIFY_RATE_LIMIT_RPS": "100",
        "ADMIN_ALLOW_BASIC_AUTH": "false",
        "SWG_LICENSE_AUTO_ACTIVATE": "false",
        "SWG_APPLIANCE_MODE": "0",
        "AUDIT_CHAIN_SIGNING_KEY": "k" * 44,
    }


def _doc_statuses(module: str, env: dict[str, str]) -> dict[str, int]:
    child = os.environ.copy()
    for key in ("ENVIRONMENT", "SWG_APPLIANCE_MODE", "PYTHONPATH"):
        child.pop(key, None)
    child.update(env)
    proc = subprocess.run(
        [sys.executable, "-c", _PROBE, module],
        cwd=str(_ROOT),
        env=child,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    line = next(ln for ln in proc.stdout.splitlines() if ln.startswith("STATUS="))
    return json.loads(line[len("STATUS="):])


@pytest.mark.parametrize("module", sorted(_SIDECAR_APPS))
@pytest.mark.parametrize(
    "env",
    [
        pytest.param(_prod_env(), id="environment-production"),
        pytest.param({"SWG_APPLIANCE_MODE": "1", "ENVIRONMENT": "staging"}, id="appliance-mode"),
    ],
)
def test_api_docs_are_404_in_production_and_appliance(module: str, env: dict[str, str]) -> None:
    assert _doc_statuses(module, env) == {p: 404 for p in _DOC_PATHS}


def test_api_docs_stay_on_in_dev() -> None:
    assert _doc_statuses("sidecar.app.main", {"ENVIRONMENT": "development", "SWG_APPLIANCE_MODE": "0"}) == {
        p: 200 for p in _DOC_PATHS
    }


def _fastapi_app_files() -> set[str]:
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(_ROOT):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            if not name.endswith(".py") or name.startswith("test_"):
                continue
            path = Path(dirpath) / name
            text = path.read_text(encoding="utf-8", errors="replace")
            if "FastAPI(" not in text:
                continue
            for node in ast.walk(ast.parse(text, filename=str(path))):
                if isinstance(node, ast.Call):
                    fn = node.func
                    fname = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
                    if fname == "FastAPI":
                        found.add(path.relative_to(_ROOT).as_posix())
    return found


def test_every_fastapi_app_in_the_repo_is_covered() -> None:
    found = _fastapi_app_files()
    covered = set(_SIDECAR_APPS.values())
    assert found - covered - set(_NOT_COVERED) == set(), "new FastAPI app: check its docs here"
    # Stale entries fail too, so the lists stay true.
    assert covered <= found, covered - found
    assert set(_NOT_COVERED) <= found, set(_NOT_COVERED) - found

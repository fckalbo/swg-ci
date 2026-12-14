"""W2-PF11: the root-side CA step (amastan-ca-activated.path) is triggered only by the
certificate manager's marker certs/.ca-rotate/activated. That marker lives in certs/, so the only
container that can write it must be the certificate manager: no other service mounts any part of
certs/ read-write, in every layout (Lite, Community, Community over HTTPS, the HA lab, Standard).
The step itself takes no input from the marker (tests/productization/image/test_amastan_ca_activated.sh).
"""

from __future__ import annotations

import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.skip("docker CLI required for compose config", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    render_goblin_fixture_dir,
    run_compose_config_in_temp_project,
)

MARKER = "/opt/amastan/certs/.ca-rotate/activated"


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


@pytest.fixture(scope="module")
def models():
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.pop("ADMIN_UI_SCHEME", None)
    https = dict(env, ADMIN_UI_SCHEME="https")
    cases = {
        "community": (compose_argv_with_env_file(appliance_pack_argv("community", env)), env),
        "lite": (compose_argv_with_env_file(appliance_pack_argv("lite", env)), env),
        "community https": (compose_argv_with_env_file(appliance_pack_argv("community", https)), https),
        "ha lab": (_lab_ha_argv(), env),
        "standard": (deploy_print_compose_argv(layout="standard"), env),
    }
    out = {}
    for label, (argv, case_env) in cases.items():
        out[label] = run_compose_config_in_temp_project(
            argv, case_env, dotenv="# compose test stub\n",
            secrets={"cert-rotator.env": "", "sidecar.env": "", "mongodb.env": ""},
        )
    return out


def _certs_writers(model: dict) -> set[str]:
    """Services with a read-write bind of certs/ or of anything below it."""
    writers = set()
    for name, svc in (model.get("services") or {}).items():
        for v in svc.get("volumes") or []:
            if v.get("type") == "bind" and not v.get("read_only") and "certs" in Path(str(v.get("source") or "")).parts:
                writers.add(name)
    return writers


def test_only_the_certificate_manager_writes_certs(models) -> None:
    for label, model in models.items():
        writers = _certs_writers(model)
        assert writers <= {"cert-rotator"}, (label, writers - {"cert-rotator"})


def test_the_path_unit_watches_the_marker_in_certs() -> None:
    unit = (ROOT / "packaging/image/files/amastan-ca-activated.path").read_text(encoding="utf-8")
    watched = [line.split("=", 1)[1] for line in unit.splitlines() if re.match(r"^Path[A-Za-z]+=", line)]
    assert watched == [MARKER], watched
    lib = (ROOT / "scripts/runtime/certmgmt/ca_lifecycle.py").read_text(encoding="utf-8")
    assert 'ACTIVATION_MARKER = "activated"' in lib

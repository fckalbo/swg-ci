"""Shared set-up for tests/scripts.

Compose files name per-service secrets files (`secrets/*.env`, W2-K2; W2-L adds the two
Keycloak ones). They are not in the repository: stack-prepare creates them on an appliance. A
test that renders a compose file, or scans its env_file mounts, needs them to exist, so one
session fixture runs the create-only helper `scripts/ci/ensure-compose-secret-stubs.sh` (it
never writes to a file that exists, so a real secrets file in a lab checkout is never touched)
and checks that every stub is there.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_STUBS = ROOT / "scripts/ci/ensure-compose-secret-stubs.sh"

# Keep in sync with ensure-compose-secret-stubs.sh (W2-L adds keycloak*.env; W3-K the four
# content workers' files). test_w3_k_r6_secret_file_lists.py holds the lists together.
COMPOSE_SECRET_STUB_FILES = (
    "cert-rotator.env",
    "sidecar.env",
    "mongodb.env",
    "keycloak.env",
    "keycloak-db.env",
    "dlp-engine.env",
    "dlp-worker.env",
    "saas-posture-worker.env",
    "mail-engine.env",
    "siem-exporter.env",
)


@pytest.fixture(scope="session", autouse=True)
def compose_secret_stubs() -> None:
    """Ensure secrets/*.env exist for any test that renders or parses compose."""
    assert _STUBS.is_file(), f"missing {_STUBS.relative_to(ROOT)}"
    subprocess.run(["bash", str(_STUBS)], check=True, cwd=str(ROOT), timeout=30)
    secrets = ROOT / "secrets"
    for name in COMPOSE_SECRET_STUB_FILES:
        assert (secrets / name).exists(), f"stub helper did not create secrets/{name}"

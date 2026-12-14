import os
import subprocess
import pytest

AUDIT_LIVE = os.environ.get("AUDIT_LIVE", "1") == "1"
SIDECAR = os.environ.get("SWG_SIDECAR_URL", "http://127.0.0.1:8010")
PROXY = os.environ.get("SWG_PROXY_URL", "http://127.0.0.1:80")
REPO = os.environ.get("SWG_REPO", "/home/swg/swg-project")


def pytest_configure(config):
    config.addinivalue_line("markers", "live: requires running lab appliance stack")


@pytest.fixture(scope="session")
def sidecar_url():
    return SIDECAR.rstrip("/")


@pytest.fixture(scope="session")
def proxy_url():
    return PROXY.rstrip("/")


def _jwt(*args: str) -> str:
    cmd = ["python3", f"{REPO}/scripts/identity/generate_jwt.py", *args]
    out = subprocess.check_output(cmd, text=True).strip().splitlines()[-1]
    assert out.count(".") == 2
    return out


@pytest.fixture(scope="session")
def admin_jwt():
    if not AUDIT_LIVE:
        pytest.skip("AUDIT_LIVE!=1")
    return _jwt("--sub", "audit-admin", "--tenant_id", "global", "--roles", "policy_editor,admin")


@pytest.fixture(scope="session")
def classify_jwt():
    if not AUDIT_LIVE:
        pytest.skip("AUDIT_LIVE!=1")
    return _jwt("--sub", "audit-classify", "--tenant_id", "global", "--audience", "swg-classify")


@pytest.fixture(scope="session")
def auditor_jwt():
    if not AUDIT_LIVE:
        pytest.skip("AUDIT_LIVE!=1")
    return _jwt("--sub", "audit-auditor", "--tenant_id", "global", "--roles", "auditor")

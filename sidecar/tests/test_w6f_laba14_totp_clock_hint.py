"""LABA-14 (Lab A S08): a refused one-time code says when the appliance clock is not synchronised.

With the box clock 20 minutes off, a correct authenticator code was refused with only
"Invalid one-time code". The refusal now also says that the appliance clock is not synchronised,
read from the same clock state Health shows (host-agent node facts ``clock_sync``,
``metrics_api.collect_node_facts``). The code is still refused, the attempt still counts in the
throttle, and nothing is said when the clock is synchronised or its state is not known.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app import metrics_api
from sidecar.tests.fake_admin_users import PASSWORD, account, session_env

SECRET = "JBSWY3DPEHPK3PXP"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    return session_env(monkeypatch, tmp_path, [account("karim", ["superadmin"], totp_secret=SECRET)])


def _clock(monkeypatch: pytest.MonkeyPatch, facts) -> list[int]:
    calls = [0]

    async def node_facts():
        calls[0] += 1
        return facts

    monkeypatch.setattr(metrics_api, "_read_host_node_facts", node_facts)
    return calls


def _refused(client: TestClient, **body):
    client.cookies.clear()
    r = client.post("/api/auth/login", json={"username": "karim", "password": PASSWORD, **body})
    client.cookies.clear()
    return r


def test_wrong_code_with_unsynchronised_clock_says_so(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _clock(monkeypatch, {"clock_sync": {"synchronised": False, "source": None, "state": "known"}})
    with TestClient(app_main.app) as client:
        r = _refused(client, totp_code="000000")
    assert r.status_code == 401
    body = r.json()
    assert body["detail"] == "Invalid one-time code"  # same refusal the console already maps
    assert body.get("clock_synchronised") is False, body
    hint = str(body.get("hint") or "")
    assert "clock" in hint.lower() and "not synchronised" in hint.lower(), hint
    assert "session" not in r.cookies and r.cookies.get(config_mod.ADMIN_SESSION_COOKIE_NAME) is None


@pytest.mark.parametrize(
    "facts",
    [
        pytest.param({"clock_sync": {"synchronised": True, "source": "NTP", "state": "known"}}, id="synchronised"),
        pytest.param({"clock_sync": {"synchronised": None, "source": None, "state": "not_known"}}, id="not-known"),
        pytest.param(None, id="host-agent-unreadable"),
    ],
)
def test_wrong_code_says_nothing_about_the_clock_unless_known_unsynchronised(
    env, monkeypatch: pytest.MonkeyPatch, facts
) -> None:
    _clock(monkeypatch, facts)
    with TestClient(app_main.app) as client:
        r = _refused(client, totp_code="000000")
    assert r.status_code == 401
    body = r.json()
    assert body["detail"] == "Invalid one-time code"
    assert "clock_synchronised" not in body and "hint" not in body, body


def test_wrong_password_never_reveals_the_clock(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """The hint follows a correct password only: nobody learns appliance state from a guess."""
    calls = _clock(monkeypatch, {"clock_sync": {"synchronised": False, "source": None, "state": "known"}})
    with TestClient(app_main.app) as client:
        client.cookies.clear()
        r = client.post("/api/auth/login", json={"username": "karim", "password": "wrong-password-1", "totp_code": "000000"})
    assert r.status_code == 401
    assert "clock_synchronised" not in r.json() and "hint" not in r.json()
    assert calls[0] == 0


def test_refused_recovery_code_says_nothing_about_the_clock(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Recovery codes do not depend on the clock."""
    _clock(monkeypatch, {"clock_sync": {"synchronised": False, "source": None, "state": "known"}})
    with TestClient(app_main.app) as client:
        r = _refused(client, recovery_code="AAAA-BBBB-CCCC")
    assert r.status_code == 401
    assert "clock_synchronised" not in r.json()

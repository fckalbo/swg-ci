"""W2-PF2: the Keycloak health row follows the single sign-on switch.

Wave 2 proof, fresh Lite box, SWG_SSO_ENABLED='0': no Keycloak container exists by design
(W2-L), yet GET /api/dashboard/system-health said ``Keycloak: unhealthy`` and the Health page
showed a Problem.

- switch off: the row says single sign-on is off (``not_configured``), nothing is probed, and
  the component is not written as down in the metrics;
- switch on, Keycloak answers: ``healthy``;
- switch on, no answer in the first minutes after the sidecar's container started:
  ``starting`` (the state W2-L gave the sign-in page: 3 minutes, then failed);
- switch on, no answer after that: ``unhealthy``.

The switch is read through the sidecar's one reader (config.parse_sso_enabled): exactly "1" is on.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

try:
    from app import config as config_mod
    from app import database as database_mod
    from app import metrics_api as metrics_mod
    from app.auth import Identity
except ImportError:  # pragma: no cover - laptop `PYTHONPATH=repo` layout
    from sidecar.app import config as config_mod
    from sidecar.app import database as database_mod
    from sidecar.app import metrics_api as metrics_mod
    from sidecar.app.auth import Identity

KEYCLOAK_HOST = "keycloak:8080"


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


class _Client:
    """Every component answers 200 except Keycloak, which answers as the test says."""

    def __init__(self, keycloak: str) -> None:
        self.keycloak = keycloak  # "up" | "refused" | "500"
        self.urls: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None

    async def get(self, url, *_a, **_k):
        url = str(url)
        self.urls.append(url)

        class Resp:
            status_code = 200
            text = "ready"

        if KEYCLOAK_HOST in url:
            if self.keycloak == "refused":
                raise metrics_mod.httpx.ConnectError("Name or service not known")
            if self.keycloak == "500":
                Resp.status_code = 500
        return Resp()


def _up_series(component: str) -> float | None:
    """The value swg_system_health_up carries for a component, None when it was never written."""
    for fam in metrics_mod.swg_system_health_up.collect():
        for s in fam.samples:
            if s.labels.get("component") == component:
                return s.value
    return None


@pytest.fixture
def health(monkeypatch):
    """Run the system-health route with a scripted Keycloak; returns (row, client)."""
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    monkeypatch.delenv("DASHBOARD_KEYCLOAK_HEALTH", raising=False)
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds"))
    )
    # A healthy box has its admin-trail signing key (W6-R: without one "Admin trail signing" is red).
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "k" * 44)
    for flag in ("FF_FILE_SCAN_ENABLED", "FF_DNS_BLOCKING_ENABLED", "FF_OPA_ENABLED", "FF_ZTNA_ENABLED",
                 "FF_MAIL_PACK", "FF_URLVET_PACK", "DLP_ENGINE_CLASSIFY", "DLP_WORKER_EXTERNAL"):
        monkeypatch.setattr(config_mod, flag, False)
    try:
        metrics_mod.swg_system_health_up.remove("keycloak")
    except KeyError:
        pass

    async def run(*, sso: bool, keycloak: str, container_age: float | None = 3600.0):
        monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", sso)
        monkeypatch.setattr(metrics_mod, "_container_age_seconds", lambda: container_age, raising=False)
        client = _Client(keycloak)
        monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: client)
        body = await metrics_mod.dashboard_system_health(_user())
        rows = [c for c in body["components"] if c["id"] == "keycloak"]
        assert len(rows) == 1, "exactly one Keycloak row, whatever the switch says"
        return rows[0], client, body

    return run


# --- switch off: absent by design -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sso_off_keycloak_is_not_a_failed_component(health) -> None:
    row, client, body = await health(sso=False, keycloak="refused")

    assert row["status"] == "not_configured"
    assert row["status"] not in ("unhealthy", "proxy_down", "unknown")
    assert not [c for c in body["components"] if c["status"] == "unhealthy"]


@pytest.mark.asyncio
async def test_sso_off_says_so_in_plain_words(health) -> None:
    row, _client, _body = await health(sso=False, keycloak="refused")

    words = f"{row.get('detail', '')} {row.get('honesty', '')}"
    assert "single sign-on is off" in words.lower()
    # Admin text: no setting or variable name.
    assert "SWG_" not in words and "_ENABLED" not in words and "=" not in words


@pytest.mark.asyncio
async def test_sso_off_nothing_is_probed(health) -> None:
    """No request to a service that does not exist (a DNS wait on every Health refresh)."""
    _row, client, _body = await health(sso=False, keycloak="refused")

    assert not [u for u in client.urls if KEYCLOAK_HOST in u]


@pytest.mark.asyncio
async def test_sso_off_is_not_written_as_down_in_the_metrics(health) -> None:
    """swg_system_health_up{component="keycloak"} 0 would be a down component for any rule."""
    await health(sso=False, keycloak="refused")

    assert _up_series("keycloak") is None


@pytest.mark.asyncio
async def test_sso_off_even_when_a_keycloak_answers(health) -> None:
    """The switch decides (the HA lab keeps a Keycloak container whatever the switch says)."""
    row, client, _body = await health(sso=False, keycloak="up")

    assert row["status"] == "not_configured"
    assert not [u for u in client.urls if KEYCLOAK_HOST in u]


@pytest.mark.parametrize("raw,on", [("1", True), (" 1 ", True), ("0", False), ("", False), (None, False),
                                    ("true", False), ("yes", False), ("on", False), ("01", False)])
def test_the_one_reader_exactly_one_is_on(raw, on) -> None:
    assert config_mod.parse_sso_enabled(raw)[0] is on


# --- switch on -------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sso_on_keycloak_up_is_healthy(health) -> None:
    row, client, _body = await health(sso=True, keycloak="up")

    assert row["status"] == "healthy"
    assert [u for u in client.urls if KEYCLOAK_HOST in u]
    assert _up_series("keycloak") == 1.0


@pytest.mark.parametrize("answer", ["refused", "500"])
@pytest.mark.asyncio
async def test_sso_on_keycloak_really_down_is_unhealthy(health, answer) -> None:
    row, _client, _body = await health(sso=True, keycloak=answer, container_age=3600.0)

    assert row["status"] == "unhealthy"
    assert _up_series("keycloak") == 0.0


@pytest.mark.parametrize("answer", ["refused", "500"])
@pytest.mark.asyncio
async def test_sso_on_keycloak_starting(health, answer) -> None:
    """The first 3 minutes after the container started: starting, not a Problem."""
    row, _client, body = await health(sso=True, keycloak=answer, container_age=20.0)

    assert row["status"] == "starting"
    assert "starting" in f"{row.get('detail', '')} {row.get('honesty', '')}".lower()
    assert not [c for c in body["components"] if c["status"] == "unhealthy"]
    # Not yet down: nothing is written for a rule to read as down.
    assert _up_series("keycloak") is None


@pytest.mark.asyncio
async def test_starting_ends_after_three_minutes(health) -> None:
    row, _c, _b = await health(sso=True, keycloak="refused", container_age=179.0)
    assert row["status"] == "starting"
    row, _c, _b = await health(sso=True, keycloak="refused", container_age=180.0)
    assert row["status"] == "unhealthy"


@pytest.mark.asyncio
async def test_unknown_start_time_never_hides_a_down_keycloak(health) -> None:
    """The start time cannot be read: no benefit of the doubt, the row says unhealthy."""
    row, _client, _body = await health(sso=True, keycloak="refused", container_age=None)

    assert row["status"] == "unhealthy"


@pytest.mark.asyncio
async def test_a_healthy_keycloak_is_healthy_even_while_young(health) -> None:
    row, _client, _body = await health(sso=True, keycloak="up", container_age=5.0)

    assert row["status"] == "healthy"


def test_container_age_reads_the_first_process(tmp_path, monkeypatch) -> None:
    """Age = host uptime minus the start of the container's first process (/proc/1/stat field 22)."""
    proc = tmp_path / "proc"
    (proc / "1").mkdir(parents=True)
    ticks = metrics_mod.os.sysconf("SC_CLK_TCK")
    fields_after_comm = ["S"] + ["0"] * 18 + [str(1000 * ticks)] + ["0"] * 10
    # A process name with spaces and parentheses must not shift the fields.
    (proc / "1" / "stat").write_text("1 (guni corn) (x)) " + " ".join(fields_after_comm) + "\n")
    (proc / "uptime").write_text("1042.50 900.00\n")

    assert metrics_mod._container_age_seconds(str(proc)) == pytest.approx(42.5)


def test_container_age_unreadable_is_none(tmp_path) -> None:
    assert metrics_mod._container_age_seconds(str(tmp_path / "no-proc")) is None
    proc = tmp_path / "proc"
    (proc / "1").mkdir(parents=True)
    (proc / "1" / "stat").write_text("garbage")
    (proc / "uptime").write_text("1042.50 900.00\n")
    assert metrics_mod._container_age_seconds(str(proc)) is None

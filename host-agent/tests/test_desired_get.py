"""GET /v1/network/desired must exist (older builds only had POST → 405)."""

from unittest.mock import patch

import ipaddress
import pytest
from fastapi.testclient import TestClient

from swg_host_agent.app import app
from swg_host_agent.models import (
    DataInterfaceDesiredConfig,
    HostInterfaceIpv4Config,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
)


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _linked_doc() -> NetworkDesiredDocument:
    return NetworkDesiredDocument(
        management=InterfaceDesiredConfig(
            interface="enp1s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.0.1.50"),
                prefix_length=24,
                gateway=ipaddress.IPv4Address("10.0.1.1"),
            ),
        ),
        data=DataInterfaceDesiredConfig(
            interface="enp2s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.10.0.2"),
                prefix_length=24,
            ),
        ),
        plane_isolation="linked",
    )


def test_get_desired_is_allowed_not_405(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWG_HOST_AGENT_TOKEN", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    with patch("swg_host_agent.app.st.read_desired", return_value=_linked_doc()):
        resp = client.get("/v1/network/desired")
    assert resp.status_code != 405
    assert resp.status_code == 200
    assert resp.json()["plane_isolation"] == "linked"


def test_get_desired_404_when_unset(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWG_HOST_AGENT_TOKEN", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    with patch("swg_host_agent.app.st.read_desired", return_value=None):
        resp = client.get("/v1/network/desired")
    assert resp.status_code == 404
    assert resp.status_code != 405

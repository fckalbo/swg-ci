from __future__ import annotations

from pathlib import Path

import pytest

from control.catalog import image_pull_ref, load_catalog
from runner.broker import DockerBroker
from runner.protocol import RpcError
from runner.registry import SessionRegistry
from runner.tests.test_broker import CATALOG, FakeClient, _firefox_spec


def _broker(client: FakeClient, state: Path) -> DockerBroker:
    return DockerBroker(
        client,
        catalog_path=CATALOG,
        registry=SessionRegistry(),
        sessions_network="goblin-sessions",
        state_root=state,
        public_ip="203.0.113.10",
        appliance=True,
    )


def test_runner_id_persists_and_stop_works_after_fresh_registry(tmp_path: Path) -> None:
    state = tmp_path / "var"
    client = FakeClient()
    ref = image_pull_ref(load_catalog(CATALOG)["by_id"]["firefox"])
    client.images.pull(ref)

    broker1 = _broker(client, state)
    out = broker1.start_session(_firefox_spec())
    cid = str(out["container_id"])

    broker2 = _broker(client, state)
    assert broker2.oom_snapshot(cid)["oom_killed"] is False
    assert broker2.stop_session(cid)["ok"] is True


def test_control_cannot_forge_runner_stamp_labels(tmp_path: Path) -> None:
    broker = _broker(FakeClient(), tmp_path / "var")
    spec = _firefox_spec()
    spec["labels"] = dict(spec.get("labels") or {})
    spec["labels"]["goblin.runner"] = "1"
    with pytest.raises(RpcError) as exc:
        broker.start_session(spec)
    assert exc.value.code == "unsafe_spec"
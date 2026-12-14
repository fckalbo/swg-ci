from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from control.docker_runner import build_spec
from control.spec_codec import spec_to_dict
from runner.broker import DockerBroker
from runner.protocol import RpcError
from runner.registry import SessionRegistry

CATALOG = Path(__file__).resolve().parents[2] / "catalog" / "images.json"
STATE = Path(os.environ.get("TEST_TMPDIR", "/tmp")) / f"goblin-runner-test-{os.getuid()}"


def _broker(client: FakeClient | None = None, *, state_root: Path | None = None) -> DockerBroker:
    root = state_root or STATE
    root.mkdir(parents=True, exist_ok=True)
    return DockerBroker(
        client or FakeClient(),
        catalog_path=CATALOG,
        registry=SessionRegistry(),
        sessions_network="goblin-sessions",
        state_root=root,
        public_ip="203.0.113.10",
        appliance=True,
    )
FIREFOX_DIGEST = "sha256:415730ef9e3c35d850fdbbb95aa150cb9eda0b9c260c61d1974fb3af39cb71c3"


@dataclass
class FakeContainer:
    id: str
    status: str = "running"
    name: str = ""
    labels: dict[str, str] = field(default_factory=dict)
    attrs: dict[str, Any] = field(default_factory=dict)


class FakeContainers:
    def __init__(self) -> None:
        self._by_id: dict[str, FakeContainer] = {}
        self.run_called: list[dict[str, Any]] = []

    def run(self, image: str, **kwargs: Any) -> FakeContainer:
        self.run_called.append(kwargs)
        cid = f"cid-{len(self._by_id)}"
        name = str(kwargs.get("name") or cid)
        c = FakeContainer(id=cid, name=name, labels=dict(kwargs.get("labels") or {}))
        self._by_id[cid] = c
        return c

    def get(self, cid: str) -> FakeContainer:
        if cid not in self._by_id:
            if cid == "goblin-proxy":
                return FakeContainer(id="goblin-proxy", name="goblin-proxy", status="running")
            raise KeyError(cid)
        return self._by_id[cid]

    def list(self, **_: Any) -> list[FakeContainer]:
        return list(self._by_id.values())


class FakeImages:
    def get(self, ref: str) -> Any:
        class Img:
            attrs = {"RepoDigests": [ref if "@" in ref else f"x@{FIREFOX_DIGEST}"]}
            id = FIREFOX_DIGEST

        return Img()

    def pull(self, ref: str) -> None:
        return None


class FakeClient:
    def __init__(self) -> None:
        self.containers = FakeContainers()
        self.images = FakeImages()

    def ping(self) -> None:
        return None


def _firefox_spec(**overrides: Any) -> dict[str, Any]:
    image = {
        "id": "firefox",
        "repo": "ghcr.io/m1k1o/neko/firefox",
        "digest": FIREFOX_DIGEST,
    }
    spec = build_spec(
        session_id="gbl_cafebabe01",
        image=image,
        bind_ip="203.0.113.10",
        http_port=9001,
        udp_port=52001,
        session_password="secret",
        network="goblin-sessions",
        mem_limit_mib=2560,
        cpus=1.5,
        pids_limit=1024,
        require_digest=True,
        appliance=True,
    )
    data = spec_to_dict(spec)
    data.update(overrides)
    return data


def test_broker_refuses_privileged() -> None:
    broker = _broker()
    spec = _firefox_spec()
    spec["privileged"] = True
    with pytest.raises(RpcError) as exc:
        broker.start_session(spec)
    assert "unsafe" in exc.value.code or exc.value.code == "unsafe_spec"


def test_broker_refuses_sock_mount() -> None:
    broker = _broker()
    spec = _firefox_spec(binds=["/var/run/docker.sock:/var/run/docker.sock"])
    with pytest.raises(RpcError):
        broker.start_session(spec)


def test_broker_refuses_unpinned_image() -> None:
    broker = _broker()
    spec = _firefox_spec(image_ref="ghcr.io/m1k1o/neko/firefox:latest")
    with pytest.raises(RpcError) as exc:
        broker.start_session(spec)
    assert exc.value.code in ("unpinned_image", "unsafe_spec")


def test_broker_refuses_foreign_container() -> None:
    client = FakeClient()
    client.containers._by_id["x"] = FakeContainer(id="x", labels={})
    broker = _broker(client)
    with pytest.raises(RpcError):
        broker.inspect_session("x")


def test_broker_refuses_unknown_proxy_op() -> None:
    broker = _broker()
    with pytest.raises(RpcError):
        broker.proxy_exec("restart")


def test_broker_accepts_safe_start() -> None:
    broker = _broker()
    out = broker.start_session(_firefox_spec())
    assert out["container_id"]
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from control.docker_runner import build_spec
from control.spec_codec import spec_to_dict
from runner.protocol import RpcError
from runner.validate_spec import validate_start_spec

from runner.tests.test_broker import STATE

CATALOG = Path(__file__).resolve().parents[2] / "catalog" / "images.json"
DIGEST = "sha256:415730ef9e3c35d850fdbbb95aa150cb9eda0b9c260c61d1974fb3af39cb71c3"
STATE.mkdir(parents=True, exist_ok=True)


def _spec(**kw: Any) -> tuple:
    image = {"id": "firefox", "repo": "ghcr.io/m1k1o/neko/firefox", "digest": DIGEST}
    spec = build_spec(
        session_id="gbl_cafebabe02",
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
    raw = spec_to_dict(spec)
    raw.update(kw)
    return spec_from_dict(raw), raw


def spec_from_dict(raw):
    from control.spec_codec import spec_from_dict as sfd

    return sfd(raw)


def test_refuses_hop_network() -> None:
    spec, raw = _spec(network="goblin-hop")
    with pytest.raises(RpcError):
        validate_start_spec(
            spec, raw, catalog_path=CATALOG, sessions_network="goblin-sessions",
            public_ip="203.0.113.10", appliance=True, mgmt_ip=None, state_root=STATE,
        )


def test_refuses_container_network_mode() -> None:
    spec, raw = _spec()
    raw["network_mode"] = "container:goblin-control"
    with pytest.raises(RpcError):
        validate_start_spec(
            spec, raw, catalog_path=CATALOG, sessions_network="goblin-sessions",
            public_ip="203.0.113.10", appliance=True, mgmt_ip=None, state_root=STATE,
        )


def test_refuses_wrong_catalog_digest() -> None:
    spec, raw = _spec(image_ref=f"ghcr.io/m1k1o/neko/firefox@{DIGEST[:-4]}dead")
    with pytest.raises(RpcError) as exc:
        validate_start_spec(
            spec, raw, catalog_path=CATALOG, sessions_network="goblin-sessions",
            public_ip="203.0.113.10", appliance=True, mgmt_ip=None, state_root=STATE,
        )
    assert exc.value.code == "unpinned_image"
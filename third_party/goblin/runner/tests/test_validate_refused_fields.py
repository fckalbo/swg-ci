from __future__ import annotations

from pathlib import Path

import pytest

from control.docker_runner import build_spec
from control.spec_codec import spec_from_dict, spec_to_dict
from runner.protocol import RpcError
from runner.validate_spec import validate_start_spec

CATALOG = Path(__file__).resolve().parents[2] / "catalog" / "images.json"
DIGEST = "sha256:415730ef9e3c35d850fdbbb95aa150cb9eda0b9c260c61d1974fb3af39cb71c3"
from runner.tests.test_broker import STATE

STATE.mkdir(parents=True, exist_ok=True)
PUBLIC = "203.0.113.10"


def _base_raw(**extra: object) -> dict:
    image = {"id": "firefox", "repo": "ghcr.io/m1k1o/neko/firefox", "digest": DIGEST}
    spec = build_spec(
        session_id="gbl_cafebabe99",
        image=image,
        bind_ip=PUBLIC,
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
    raw.update(extra)
    return raw


def _validate(raw: dict) -> None:
    spec = spec_from_dict(raw)
    validate_start_spec(
        spec, raw, catalog_path=CATALOG, sessions_network="goblin-sessions",
        public_ip=PUBLIC, appliance=True, mgmt_ip=None, state_root=STATE,
    )


@pytest.mark.parametrize(
    "patch",
    [
        {"pid_mode": "host"},
        {"ipc_mode": "host"},
        {"uts_mode": "host"},
        {"userns_mode": "host"},
        {"sysctls": {"net.ipv4.ip_forward": "1"}},
        {"extra_hosts": {"evil": "1.2.3.4"}},
        {"dns": ["8.8.8.8"]},
        {"volumes_from": ["x"]},
        {"network_mode": "host"},
        {"restart_policy": {"Name": "always"}},
        {"devices": ["/dev/zero"]},
        {"cap_add": ["SYS_ADMIN"]},
    ],
)
def test_refuses_forbidden_spec_keys(patch: dict) -> None:
    with pytest.raises(RpcError):
        _validate(_base_raw(**patch))


def test_refuses_port_bind_not_public_ip() -> None:
    raw = _base_raw()
    raw["ports"] = {"8080/tcp": ("192.168.1.1", 9001)}
    with pytest.raises(RpcError):
        _validate(raw)


def test_refuses_bind_outside_overlay() -> None:
    raw = _base_raw(binds=["/etc/passwd:/etc/passwd:ro"])
    with pytest.raises(RpcError):
        _validate(raw)


def test_refuses_bind_traversal() -> None:
    overlay = f"{STATE}/start-url-overlays/sha256/x/sessions/gbl_cafebabe99/policies.json"
    raw = _base_raw(binds=[f"{STATE}/../etc/passwd:{overlay}:ro"])
    with pytest.raises(RpcError):
        _validate(raw)
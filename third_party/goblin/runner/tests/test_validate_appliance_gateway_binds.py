"""W-4 pf15-A: appliance gateway binds must stay under the state root.

Diag (attempt16 item1): create fails with
  unsafe_spec: bind outside state root
because W3-R2 mounted the appliance CA from GOBLIN_TLS_CA
(/run/secrets/tls-ca.crt → /etc/goblin/appliance-ca.crt:ro), which is outside
GOBLIN_STATE_DIR. Policy overlays already live under start-url-overlays/; the CA
must too. Seccomp is security_opt (not a bind) but a full appliance start-spec
still carries it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from control.docker_runner import DEFAULT_NEKO_SECCOMP_HOST_PATH, build_spec
from control.spec_codec import spec_from_dict, spec_to_dict
from control.start_url import APPLIANCE_CA_CONTAINER, FIREFOX_POLICY_CONTAINER
from runner.protocol import RpcError
from runner.validate_spec import validate_start_spec

from runner.tests.test_broker import STATE

CATALOG = Path(__file__).resolve().parents[2] / "catalog" / "images.json"
DIGEST = "sha256:415730ef9e3c35d850fdbbb95aa150cb9eda0b9c260c61d1974fb3af39cb71c3"
DIGEST_HEX = DIGEST.removeprefix("sha256:")
PUBLIC = "203.0.113.10"
SESSION_ID = "gbl_cafebabe99"

STATE.mkdir(parents=True, exist_ok=True)


def _sessions_dir() -> Path:
    d = STATE / "start-url-overlays" / DIGEST_HEX / "firefox" / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _base_raw(**extra: object) -> dict:
    image = {"id": "firefox", "repo": "ghcr.io/m1k1o/neko/firefox", "digest": DIGEST}
    spec = build_spec(
        session_id=SESSION_ID,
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
        behind_proxy=True,
        proxy_required=True,
    )
    raw = spec_to_dict(spec)
    raw.update(extra)
    return raw


def _validate(raw: dict) -> None:
    spec = spec_from_dict(raw)
    validate_start_spec(
        spec,
        raw,
        catalog_path=CATALOG,
        sessions_network="goblin-sessions",
        public_ip=PUBLIC,
        appliance=True,
        mgmt_ip=None,
        state_root=STATE,
    )


def test_appliance_gateway_policy_ca_seccomp_validates() -> None:
    """Full appliance start-spec: gateway policy + CA under state root + seccomp."""
    sessions = _sessions_dir()
    policy_host = sessions / f"{SESSION_ID}.json"
    ca_host = sessions / f"{SESSION_ID}-appliance-ca.crt"
    policy_host.write_text('{"policies":{"Proxy":{"Locked":true}}}\n', encoding="utf-8")
    ca_host.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")

    raw = _base_raw(
        binds=[
            f"{policy_host}:{FIREFOX_POLICY_CONTAINER}:ro",
            f"{ca_host}:{APPLIANCE_CA_CONTAINER}:ro",
        ],
        security_opt=[
            "no-new-privileges:true",
            f"seccomp={DEFAULT_NEKO_SECCOMP_HOST_PATH}",
        ],
    )
    _validate(raw)  # must not raise


def test_refuses_appliance_ca_bind_outside_state_root() -> None:
    """R2 regression: GOBLIN_TLS_CA in-container path must not be a session bind."""
    sessions = _sessions_dir()
    policy_host = sessions / f"{SESSION_ID}.json"
    policy_host.write_text("{}\n", encoding="utf-8")
    # Exact shape control/app.py used before the fix (diag: bind outside state root).
    outside_ca = "/run/secrets/tls-ca.crt"
    raw = _base_raw(
        binds=[
            f"{policy_host}:{FIREFOX_POLICY_CONTAINER}:ro",
            f"{outside_ca}:{APPLIANCE_CA_CONTAINER}:ro",
        ],
    )
    with pytest.raises(RpcError) as exc:
        _validate(raw)
    assert exc.value.code == "unsafe_spec"
    assert exc.value.message == "bind outside state root"


def test_refuses_arbitrary_host_bind_still() -> None:
    """Do not widen the validator: a host path outside the root stays refused."""
    raw = _base_raw(binds=["/etc/passwd:/etc/passwd:ro"])
    with pytest.raises(RpcError) as exc:
        _validate(raw)
    assert exc.value.code == "unsafe_spec"
    # /etc is a forbidden prefix → "bind path"; either refusal is fine, never accept.
    assert exc.value.message in {"bind path", "bind outside state root"}

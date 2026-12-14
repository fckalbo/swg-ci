"""Compose default GOBLIN_HOP_URL must validate as a hop base (no path)."""

from __future__ import annotations

from pathlib import Path

import yaml

from sidecar.app.rbi import goblin_hop as hop

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "docker-compose.yml"
DEFAULT_HOP = "https://goblin-control:8443"
GOBLIN_MOUNT = "./config/goblin:/config/goblin:ro"


def test_compose_default_hop_url_validates() -> None:
    assert hop.validate_base_url(
        DEFAULT_HOP,
        allow_http=False,
        forbidden_hosts=frozenset({"0.0.0.0", "::", "192.168.122.78"}),
    ) == DEFAULT_HOP


def test_base_compose_goblin_token_mount_on_rbi_sidecars() -> None:
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8")) or {}
    services = data.get("services") or {}
    rbi_sidecars = ("sidecar", "sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d")
    for name in rbi_sidecars:
        svc = services.get(name)
        assert svc, f"missing service {name}"
        env = svc.get("environment") or []
        env_text = "\n".join(str(x) for x in env)
        assert "GOBLIN_HOP_TOKEN_FILE" in env_text, f"{name} missing GOBLIN_HOP_TOKEN_FILE"
        vols = [str(v) for v in (svc.get("volumes") or [])]
        assert GOBLIN_MOUNT in vols, f"{name} missing {GOBLIN_MOUNT}"
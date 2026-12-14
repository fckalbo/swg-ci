"""W2-K2: static compose/Dockerfile/template assertions (no Docker required)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

COMPOSE_FILES = (
    ROOT / "docker-compose.yml",
    ROOT / "docker-compose.lab-appliance.yml",
    ROOT / "compose/layout/standard.yml",
    ROOT / "compose/community/appliance-services.yml",
)

ENVOY_TEMPLATES = (
    ROOT / "config/envoy.yaml.tmpl",
    ROOT / "config/envoy-a.yaml.tmpl",
    ROOT / "config/envoy-b.yaml.tmpl",
    ROOT / "config/envoy-standard.yaml.tmpl",
)


def _service_block(text: str, name: str) -> str:
    """Return the indented block for `name:` under top-level services (best-effort)."""
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    assert m, f"service {name!r} not found"
    return m.group(0)


def test_cert_rotator_has_no_docker_socket_mount():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = _service_block(text, "cert-rotator")
    assert "docker.sock" not in block, "cert-rotator must not mount the Docker socket"


def test_cert_rotator_and_sidecar_run_non_root():
    df_rot = (ROOT / "Dockerfile.cert-rotator").read_text(encoding="utf-8")
    df_side = (ROOT / "sidecar/Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"(?m)^USER 10004\b", df_rot), "Dockerfile.cert-rotator must USER 10004"
    assert re.search(r"(?m)^USER 10005\b", df_side), "sidecar/Dockerfile must USER 10005"
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    rot = _service_block(text, "cert-rotator")
    assert re.search(r"(?m)^\s+user:\s+[\"']?10004:10004", rot), "compose cert-rotator user 10004"
    # sidecar (single) and sidecar-a must declare the non-root user
    for name in ("sidecar", "sidecar-a"):
        if re.search(rf"(?m)^  {name}:", text):
            block = _service_block(text, name)
            assert re.search(r"(?m)^\s+user:\s+[\"']?10005:10005", block), f"{name} must run as 10005"


def test_cadvisor_not_privileged():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = _service_block(text, "cadvisor")
    assert "privileged: true" not in block, "cadvisor must not be privileged"
    assert "cap_add:" in block or "cap_add :" in block, "cadvisor should use documented capabilities"


def test_promtail_has_no_docker_socket():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = _service_block(text, "promtail")
    assert "docker.sock" not in block, "promtail must not mount docker.sock"
    cfg = (ROOT / "config/promtail/promtail-config.yaml").read_text(encoding="utf-8")
    assert "unix:///var/run/docker.sock" not in cfg, "promtail config must not use the Docker socket"
    assert "docker_sd_configs" not in cfg
    assert "/var/lib/docker/containers" in cfg or "__path__" in cfg


def test_sensitive_secrets_use_per_service_env_files():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    # Each of these secrets must appear via a secrets/*.env mount/env_file, not only the shared .env.
    for secret_file in (
        "secrets/cert-rotator.env",
        "secrets/sidecar.env",
        "secrets/mongodb.env",
    ):
        assert secret_file in text, f"compose must reference {secret_file}"
    rot = _service_block(text, "cert-rotator")
    assert "secrets/cert-rotator.env" in rot
    env_section = rot.split("env_file:")[1].split("environment:")[0] if "env_file:" in rot else ""
    assert "- .env" not in env_section
    # Shared .env must not be the sole carrier of AUDIT_CHAIN_SIGNING_KEY for sidecars.
    side = _service_block(text, "sidecar-a") if re.search(r"(?m)^  sidecar-a:", text) else _service_block(text, "sidecar")
    assert "secrets/sidecar.env" in side


def test_ha_sidecars_share_signing_key_secret_file():
    """Both HA sidecars must read the same sidecar secrets file (same AUDIT_CHAIN_SIGNING_KEY)."""
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for name in ("sidecar-a", "sidecar-b"):
        assert re.search(rf"(?m)^  {name}:", text), f"missing {name}"
        block = _service_block(text, name)
        assert "secrets/sidecar.env" in block, f"{name} must mount secrets/sidecar.env"


def test_listeners_use_sds_watched_directory():
    text = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text(encoding="utf-8")
    assert "tls_certificate_sds_secret_configs" in text or "path_config_source" in text
    assert "watched_directory" in text
    assert "certificate_chain: { filename:" not in text or "tls_certificate_sds_secret_configs" in text


def test_envoy_templates_document_or_carry_sds():
    """Static templates load LDS; each must mention SDS leaf reload (comment or secret)."""
    for path in ENVOY_TEMPLATES:
        text = path.read_text(encoding="utf-8")
        assert (
            "watched_directory" in text
            or "tls_certificate_sds" in text
            or "amastan-sds-leaf" in text
            or "SDS" in text
        ), f"{path.name} must carry or document SDS leaf reload"


def test_http_listeners_set_per_connection_buffer_limit():
    """P3-2 held uploads: plain and inspected listeners must bound the connection buffer."""
    text = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text(encoding="utf-8")
    assert "per_connection_buffer_limit_bytes" in text
    for path in ENVOY_TEMPLATES:
        body = path.read_text(encoding="utf-8")
        assert "per_connection_buffer_limit_bytes" in body, (
            f"{path.name} needs per_connection_buffer_limit_bytes on its plain listener"
        )
        # Standard layout also has inspected_listener in the static template.
        if path.name == "envoy-standard.yaml.tmpl":
            assert body.count("per_connection_buffer_limit_bytes") >= 2, (
                "envoy-standard.yaml.tmpl needs the limit on plain and inspected listeners"
            )


def test_dockerfile_cert_rotator_drops_docker_sdk():
    text = (ROOT / "Dockerfile.cert-rotator").read_text(encoding="utf-8")
    assert "docker==" not in text, "rotator image must not ship the Docker SDK"


def test_cert_rotation_daemon_has_no_docker_import():
    text = (ROOT / "scripts/runtime/cert_rotation_daemon.py").read_text(encoding="utf-8")
    assert "import docker" not in text
    assert "docker.from_env" not in text


def test_leaf_rotator_writes_server_key_0640():
    text = (ROOT / "scripts/runtime/certmgmt/leaf_rotator.py").read_text(encoding="utf-8")
    assert "_SERVER_KEY_MODE = 0o640" in text or "os.chmod(target_key, 0o640)" in text
    assert "os.chmod(target_key, 0o644)" not in text
    assert "os.chmod(stage_key, 0o644)" not in text


def test_stack_prepare_calls_merge_missing_generated_secrets():
    text = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    assert "merge-missing" in text or "MergeMissing" in text or "prep_merge_missing" in text
    up = (ROOT / "packaging/image/files/amastan-stack-up").read_text(encoding="utf-8")
    # Either stack-up or stack-prepare must invoke the priv verb / merge helper.
    combined = text + "\n" + up
    assert "stack-dotenv-merge-missing" in combined or "prep_merge_missing_secrets" in combined

"""W3-K round 2: F-131 overlays + F-147 Prometheus loads + F-148 no LEAF_WARN_DAYS=21."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Rotator token, trail key, AI drill key, Keycloak admin password, Mongo root password.
FIVE_SENSITIVE = (
    "CERT_ROTATOR_API_TOKEN",
    "AUDIT_CHAIN_SIGNING_KEY",
    "AI_DRILL_KEY",
    "KEYCLOAK_ADMIN_PASSWORD",
    "MONGODB_ROOT_PASSWORD",
)
# Also refuse the Mongo root *user* on content workers (review P0 names both).
SENSITIVE_ON_WORKERS = FIVE_SENSITIVE + ("MONGODB_ROOT_USER",)

CONTENT_WORKERS = ("dlp-engine", "dlp-worker", "saas-posture-worker", "mail-engine")

PROMETHEUS_CONFIGS = (
    ROOT / "monitoring/prometheus/prometheus.yml",
    ROOT / "monitoring/prometheus/prometheus-standard.yml",
    ROOT / "monitoring/prometheus/prometheus-ha.yml",
    ROOT / "deploy/k8s/config/prometheus-k8s.yaml",
)

# Compose files that bind-mount Prometheus configs / alert rules.
PROMETHEUS_MOUNT_FILES = (
    ROOT / "docker-compose.yml",
    ROOT / "compose/layout/standard.yml",
)


def _compose_files_defining_content_workers() -> list[Path]:
    """Every compose/overlay YAML under the repo that defines at least one content worker."""
    found: list[Path] = []
    for path in sorted(ROOT.rglob("*.yml")) + sorted(ROOT.rglob("*.yaml")):
        # Skip vendored / third_party / node_modules noise.
        rel = path.relative_to(ROOT).as_posix()
        if any(
            part in rel
            for part in (
                "node_modules/",
                "third_party/",
                ".venv/",
                "vendor/",
                "tests/prometheus/",  # rule test fixtures, not compose
            )
        ):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if any(re.search(rf"(?m)^  {re.escape(name)}:", text) for name in CONTENT_WORKERS):
            found.append(path)
    return found


def _service_block(text: str, name: str) -> str | None:
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    return m.group(0) if m else None


def _environment_section(block: str) -> str:
    if "environment:" not in block:
        return ""
    rest = block.split("environment:", 1)[1]
    m = re.search(r"(?m)^    [a-z_]+:", rest)
    return rest[: m.start()] if m else rest


def _env_file_section(block: str) -> str:
    if "env_file:" not in block:
        return ""
    return block.split("env_file:", 1)[1].split("environment:", 1)[0]


def test_every_compose_with_content_worker_lacks_sensitive_keys() -> None:
    """P0 F-131: sensitive secrets must not reach content workers in any layout."""
    files = _compose_files_defining_content_workers()
    assert files, "expected at least docker-compose.yml and appliance-data overlay"
    assert any(p.name == "docker-compose.appliance-data.yml" for p in files), (
        "HA data overlay must be covered (review P0)"
    )
    failures: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        for name in CONTENT_WORKERS:
            block = _service_block(text, name)
            if not block:
                continue
            env = _environment_section(block)
            env_file = _env_file_section(block)
            # Interpolation of sensitive keys into environment or env_file lists.
            combined = env + "\n" + env_file
            for key in SENSITIVE_ON_WORKERS:
                # Match key as an env assignment / list item / ${KEY} interpolation, not comments.
                if re.search(
                    rf"(?m)^\s*-?\s*{re.escape(key)}\s*[:=}}]",
                    combined,
                ) or re.search(rf"\$\{{{re.escape(key)}", combined):
                    failures.append(f"{path.relative_to(ROOT)} service {name}: {key}")
    assert not failures, "sensitive keys on content workers:\n" + "\n".join(failures)


def test_prometheus_configs_load_w3k_ca_alert_fragment() -> None:
    """P1 F-147: every Prometheus config must list alert-rules-w3k-ca.yml in rule_files."""
    missing: list[str] = []
    for path in PROMETHEUS_CONFIGS:
        assert path.is_file(), f"missing prometheus config {path}"
        text = path.read_text(encoding="utf-8")
        if "alert-rules-w3k-ca.yml" not in text:
            missing.append(str(path.relative_to(ROOT)))
    assert not missing, "rule_files missing alert-rules-w3k-ca.yml:\n" + "\n".join(missing)


def test_prometheus_compose_mounts_ship_w3k_ca_alert_fragment() -> None:
    """P1 F-147: every compose bind that ships alert rules must also mount the CA fragment."""
    missing: list[str] = []
    for path in PROMETHEUS_MOUNT_FILES:
        text = path.read_text(encoding="utf-8")
        if "alert-rules.yml" not in text:
            continue
        if "alert-rules-w3k-ca.yml" not in text:
            missing.append(str(path.relative_to(ROOT)))
    assert not missing, "compose mounts omit alert-rules-w3k-ca.yml:\n" + "\n".join(missing)


def test_product_and_lab_compose_do_not_ship_leaf_warn_days_21() -> None:
    """P1 F-148: LEAF_WARN_DAYS=21 must leave product and lab compose."""
    for rel in (
        "docker-compose.yml",
        "docker-compose.lab-appliance.yml",
        "docker-compose.appliance-data.yml",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "LEAF_WARN_DAYS=21" not in text, f"{rel} still ships LEAF_WARN_DAYS=21"
        assert not re.search(r"(?m)^\s*-?\s*LEAF_WARN_DAYS\s*[:=]\s*21\b", text), (
            f"{rel} still pins LEAF_WARN_DAYS to 21"
        )

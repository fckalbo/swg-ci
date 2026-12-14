"""W2-PF10 (finding 22): the sidecar can write its report and audit-bundle directories on every product layout.

On the proof image (4896e2d7) ``/data`` is root's, the sidecar runs as uid 10005, and only the HA lab layout
mounted ``/data/report-artifacts``: "Run now" failed with "Permission denied" (a bare 500). The image now
creates both directories for 10005, and the product layouts mount a named volume on each (Docker fills a
new named volume from the image, owner included; stack-prepare takes over existing ones, W2-PF3).
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DIRS = {"/data/report-artifacts": "report_artifacts", "/data/audit-bundles": "audit_bundles"}


def _dockerfile_runs() -> str:
    text = (ROOT / "sidecar/Dockerfile").read_text(encoding="utf-8")
    return re.sub(r"\\\n\s*", " ", text)


def test_the_image_creates_the_directories_for_the_sidecar_user() -> None:
    runs = _dockerfile_runs()
    for path in DIRS:
        assert re.search(rf"mkdir -p [^\n]*\s{re.escape(path)}(\s|$)", runs), f"mkdir {path}"
        assert re.search(rf"chown -R 10005:10005 [^\n]*\s{re.escape(path)}(\s|$)", runs), f"chown {path}"


def test_the_config_defaults_are_those_directories() -> None:
    text = (ROOT / "sidecar/app/config.py").read_text(encoding="utf-8")
    assert '"/data/report-artifacts"' in text and '"/data/audit-bundles"' in text


def test_every_product_sidecar_mounts_a_named_volume_on_them() -> None:
    model = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = model["services"]
    for name in ("sidecar", "sidecar-a", "sidecar-b"):
        mounts = [str(v) for v in services[name].get("volumes") or []]
        for path, volume in DIRS.items():
            assert f"{volume}:{path}" in mounts, f"{name}: {volume}:{path} not in {mounts}"
    for volume in DIRS.values():
        assert volume in (model.get("volumes") or {}), f"volume {volume} not declared"


def test_the_lab_layout_keeps_its_bind_mounts() -> None:
    text = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    assert "./data/report-artifacts:/data/report-artifacts" in text

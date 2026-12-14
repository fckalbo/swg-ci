"""W3-K F-147: promtool test for the CA alert fragment (alert-rules.yml is W2-PF26-owned)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FRAGMENT = ROOT / "monitoring/prometheus/alert-rules-w3k-ca.yml"
CASE = ROOT / "tests/prometheus/alert-rules-w3k-ca.test.yml"
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def _prometheus_image() -> str | None:
    m = re.search(
        r"image:\s*(prom/prometheus[^\s#]*)",
        (ROOT / "docker-compose.yml").read_text(encoding="utf-8"),
    )
    return m.group(1) if m else None


def test_ca_alert_fragment_promtool() -> None:
    assert FRAGMENT.is_file() and CASE.is_file()
    if not shutil.which("docker"):
        if REQUIRE:
            pytest.fail("docker is not available")
        pytest.skip("docker is not available")
    image = _prometheus_image()
    if not image:
        pytest.fail("no prom/prometheus image in docker-compose.yml")
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=30).returncode != 0:
        if REQUIRE:
            pytest.fail(f"image {image} is not present locally")
        pytest.skip(f"image {image} is not present locally")
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(FRAGMENT, Path(tmp, "alert-rules-w3k-ca.yml"))
        shutil.copy(CASE, Path(tmp, CASE.name))
        os.chmod(tmp, 0o755)
        for f in Path(tmp).iterdir():
            os.chmod(f, 0o644)
        r = subprocess.run(
            [
                "docker", "run", "--rm", "--network", "none", "--pull", "never",
                "-v", f"{tmp}:/t:ro", "--entrypoint", "promtool", image,
                "test", "rules", f"/t/{CASE.name}",
            ],
            capture_output=True, text=True, timeout=120,
        )
    assert r.returncode == 0, (r.stdout + r.stderr)[-4000:]

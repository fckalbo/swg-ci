"""Run the Prometheus rule unit tests (tests/prometheus/*.test.yml) with promtool from the
Prometheus image the stack pins. A rule that parses can still never fire (label matching), so the
expressions are evaluated on series with their real labels.

Live: needs Docker and the image locally (no pull, no network). AMASTAN_REQUIRE_LIVE=1 makes a
missing tool a failure instead of a skip.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "monitoring/prometheus/alert-rules.yml"
CASES = sorted((ROOT / "tests/prometheus").glob("*.test.yml"))
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def _prometheus_image() -> str | None:
    for compose in (ROOT / "docker-compose.yml",):
        m = re.search(r"image:\s*(prom/prometheus[^\s#]*)", compose.read_text(encoding="utf-8"))
        if m:
            return m.group(1)
    return None


def _unavailable(reason: str) -> None:
    if REQUIRE:
        pytest.fail(reason)
    pytest.skip(reason)


def _rule_files(case_text: str) -> list[str]:
    """Entries of the case's top-level ``rule_files:`` list (plain YAML list, as promtool reads it)."""
    out, inside = [], False
    for line in case_text.splitlines():
        if re.match(r"^rule_files:\s*$", line):
            inside = True
            continue
        if inside:
            if re.match(r"^\S", line):
                break
            m = re.match(r"^\s+-\s+['\"]?([^'\"#]+?)['\"]?\s*(#.*)?$", line)
            if m:
                out.append(m.group(1).strip())
    return out


def _resolve_rule_file(case: Path, name: str) -> Path | None:
    for cand in ((case.parent / name), (ROOT / "monitoring/prometheus" / Path(name).name)):
        if cand.resolve().is_file():
            return cand.resolve()
    return None


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_alert_rules_behave_on_real_labels(case: Path) -> None:
    if not shutil.which("docker"):
        _unavailable("docker is not available")
    image = _prometheus_image()
    if not image:
        pytest.fail("no prom/prometheus image is named in docker-compose.yml")
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=30).returncode != 0:
        _unavailable(f"image {image} is not present locally (this test never pulls)")
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or None) as tmp:
        shutil.copy(RULES, Path(tmp, "alert-rules.yml"))
        # Each case names its own rule files (W3-K, W3-P add separate fragments): copy every one next
        # to the case and point rule_files at the copies. A named file that cannot be found FAILs.
        text = case.read_text(encoding="utf-8")
        for name in _rule_files(text):
            src = _resolve_rule_file(case, name)
            if src is None:
                pytest.fail(f"{case.name}: rule file {name!r} not found (relative to {case.parent} or "
                            f"monitoring/prometheus/)")
            shutil.copy(src, Path(tmp, src.name))
            text = text.replace(name, src.name)
        Path(tmp, case.name).write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o755)
        for f in Path(tmp).iterdir():
            os.chmod(f, 0o644)
        r = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--pull", "never", "-v", f"{tmp}:/t:ro",
             "--entrypoint", "promtool", image, "test", "rules", f"/t/{case.name}"],
            capture_output=True, text=True, timeout=120,
        )
    assert r.returncode == 0, (r.stdout + r.stderr)[-4000:]


def test_there_is_at_least_one_rule_test_file() -> None:
    assert CASES, "tests/prometheus/*.test.yml is missing"

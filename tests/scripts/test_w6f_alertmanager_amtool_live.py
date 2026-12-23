"""W6F-LABA-ALERTS: the monitoring files load in the images the stack pins.

- Every Alertmanager file (UI-only default, Slack, generic webhook, PagerDuty) loads in the pinned
  Alertmanager (amtool check-config), and amtool's own router sends MongoDBDown to the mail
  engine's direct receiver while the Slack / webhook / PagerDuty receivers still get it (LABA-02: the bell and
  dispatch need MongoDB, so a MongoDB outage must reach chat without it).
- The Prometheus configurations with the out-of-order window (LABA-13) load in the pinned
  Prometheus (promtool check config --syntax-only: the rule and credential files live in the
  container).

Live: needs Docker and the images locally (no pull, no network). AMASTAN_REQUIRE_LIVE=1 makes a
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
COMPOSE = ROOT / "docker-compose.yml"
AM_DIR = ROOT / "monitoring/alertmanager"
PROM_DIR = ROOT / "monitoring/prometheus"
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"
SAMPLE = {
    "${SLACK_WEBHOOK_URL}": "https://hooks.example.invalid/services/x",
    "${ALERT_WEBHOOK_URL}": "http://sink.example.invalid/hook",
}


def _unavailable(reason: str) -> None:
    if REQUIRE:
        pytest.fail(reason)
    pytest.skip(reason)


def _image(prefix: str) -> str:
    m = re.search(rf"image:\s*({re.escape(prefix)}[^\s#]*)", COMPOSE.read_text(encoding="utf-8"))
    if not m:
        pytest.fail(f"no {prefix} image is named in docker-compose.yml")
    image = m.group(1)
    if not shutil.which("docker"):
        _unavailable("docker is not available")
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=30).returncode != 0:
        _unavailable(f"image {image} is not present locally (this test never pulls)")
    return image


def _run(image: str, tool: str, folder: Path, *args: str) -> subprocess.CompletedProcess:
    os.chmod(folder, 0o755)
    for f in folder.iterdir():
        os.chmod(f, 0o644)
    return subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--pull", "never", "-v", f"{folder}:/t:ro",
         "--entrypoint", tool, image, *args],
        capture_output=True, text=True, timeout=120,
    )


@pytest.mark.parametrize(
    ("name", "others"),
    [("alertmanager.yml", []), ("alertmanager.slack.yml.tpl", ["slack-pilot"]),
     ("alertmanager.webhook.yml.tpl", ["webhook-pilot"]),
     # W9-5 (CTO Q2, Q9): PagerDuty through Alertmanager only (routing_key_file, no secret in the file).
     ("alertmanager.pagerduty.yml.tpl", ["pagerduty"])],
)
def test_alertmanager_file_loads_and_routes_mongodb_down_to_the_mail_engine(name: str, others: list[str]) -> None:
    image = _image("prom/alertmanager")
    text = (AM_DIR / name).read_text(encoding="utf-8")
    for k, v in SAMPLE.items():
        text = text.replace(k, v)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or None) as tmp:
        Path(tmp, "alertmanager.yml").write_text(text, encoding="utf-8")
        r = _run(image, "amtool", Path(tmp), "check-config", "/t/alertmanager.yml")
        assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
        want = ",".join(["direct-chat", *others])
        r = _run(image, "amtool", Path(tmp), "config", "routes", "test", "--config.file=/t/alertmanager.yml",
                 f"--verify.receivers={want}", "alertname=MongoDBDown", "severity=critical", "delivery=direct")
        assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
        # Anything else is untouched by the direct route.
        r = _run(image, "amtool", Path(tmp), "config", "routes", "test", "--config.file=/t/alertmanager.yml",
                 "alertname=HighBlockRate", "severity=warning")
        assert r.returncode == 0 and "direct-chat" not in r.stdout, (r.stdout + r.stderr)[-3000:]


@pytest.mark.parametrize("name", ["prometheus-standard.yml", "prometheus-ha.yml", "prometheus.yml"])
def test_prometheus_configuration_with_the_out_of_order_window_loads(name: str) -> None:
    image = _image("prom/prometheus")
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or None) as tmp:
        shutil.copy(PROM_DIR / name, Path(tmp, "prometheus.yml"))
        r = _run(image, "promtool", Path(tmp), "check", "config", "--syntax-only", "/t/prometheus.yml")
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]

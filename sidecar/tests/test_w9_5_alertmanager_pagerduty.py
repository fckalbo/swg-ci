"""W9-5 §6.1: PagerDuty through an Alertmanager receiver template.

- The routing key is a secret file (``routing_key_file``), never in the YAML.
- ``render-alertmanager-config.sh`` picks the template only when that file exists and is not empty.
- The template keeps the direct MongoDB route and the inhibit rules of the other templates, and
  critical arrives as critical.
- CTO Q11: the PagerDuty region (``region`` file next to the key: ``us``, the default, or ``eu``)
  picks PagerDuty's documented Events API v2 endpoint. Anything else is not a choice: PagerDuty is not
  picked and the script says why. There is no free-form URL.

The script runs for real (``sh``) with its paths pointed at a temporary folder and a stub in place
of the Alertmanager binary, as in ``test_w6f_laba_alerts``.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
AM = ROOT / "monitoring" / "alertmanager"
TPL = AM / "alertmanager.pagerduty.yml.tpl"
SCRIPT = ROOT / "scripts/render-alertmanager-config.sh"
KEY_PATH = "/etc/alertmanager/pagerduty/routing.key"
CANARY_KEY = "W95CANARYpagerdutyroutingkey0000"


US_URL = "https://events.pagerduty.com/v2/enqueue"
EU_URL = "https://events.eu.pagerduty.com/v2/enqueue"


def _render(tmp_path: Path, *, key: str | None, env_extra: dict | None = None,
            region: str | None = None) -> tuple[subprocess.CompletedProcess, Path]:
    etc = tmp_path / "etc"
    (etc / "pagerduty").mkdir(parents=True)
    for name in ("alertmanager.yml", "alertmanager.slack.yml.tpl", "alertmanager.webhook.yml.tpl"):
        (etc / name).write_text((AM / name).read_text(encoding="utf-8"), encoding="utf-8")
    if TPL.is_file():
        (etc / TPL.name).write_text(TPL.read_text(encoding="utf-8"), encoding="utf-8")
    if key is not None:
        (etc / "pagerduty" / "routing.key").write_text(key, encoding="utf-8")
    if region is not None:
        (etc / "pagerduty" / "region").write_text(region, encoding="utf-8")
    stub = tmp_path / "alertmanager-stub"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o755)
    runnable = tmp_path / "render.sh"
    text = SCRIPT.read_text(encoding="utf-8").replace("/etc/alertmanager", str(etc)).replace("/bin/alertmanager", str(stub))
    runnable.write_text(text, encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "MAIL_ENGINE_TOKEN": "fixture-token", **(env_extra or {})}
    r = subprocess.run(["sh", str(runnable)], env=env, capture_output=True, text=True, timeout=30)
    return r, etc / "alertmanager.runtime.yml"


def _receivers(cfg: dict) -> dict:
    return {r["name"]: r for r in cfg.get("receivers") or []}


def test_the_template_reads_the_routing_key_from_a_file() -> None:
    assert TPL.is_file(), f"missing {TPL.relative_to(ROOT)}"
    cfg = yaml.safe_load(TPL.read_text(encoding="utf-8"))
    pd = [c for r in cfg["receivers"] for c in r.get("pagerduty_configs") or []]
    assert len(pd) == 1, pd
    assert pd[0]["routing_key_file"] == KEY_PATH
    assert "routing_key" not in pd[0] and "service_key" not in pd[0] and "service_key_file" not in pd[0]
    assert pd[0].get("send_resolved") is True
    assert "${" not in TPL.read_text(encoding="utf-8"), "no variable to substitute: nothing secret is rendered in"


def test_critical_arrives_as_critical() -> None:
    cfg = yaml.safe_load(TPL.read_text(encoding="utf-8"))
    (pd,) = [c for r in cfg["receivers"] for c in r.get("pagerduty_configs") or []]
    sev = pd["severity"]
    assert 'eq .CommonLabels.severity "critical"' in sev and "critical" in sev
    assert 'eq .CommonLabels.severity "warning"' in sev
    assert sev.strip().endswith("{{ end }}") and "info" in sev


def test_the_template_renders_with_a_key_file_and_holds_no_literal_key(tmp_path: Path) -> None:
    r, out = _render(tmp_path, key=CANARY_KEY)
    assert r.returncode == 0, r.stderr
    text = out.read_text(encoding="utf-8")
    assert CANARY_KEY not in text
    cfg = yaml.safe_load(text)
    assert any(c.get("pagerduty_configs") for c in cfg["receivers"]), "the PagerDuty template was not picked"
    key = Path(str(tmp_path / "etc" / "pagerduty" / "routing.key"))
    assert key.read_text(encoding="utf-8") == CANARY_KEY, "the script never rewrites the key file"


def test_the_script_picks_it_only_when_its_file_exists(tmp_path: Path) -> None:
    r, out = _render(tmp_path / "none", key=None)
    assert r.returncode == 0, r.stderr
    assert "pagerduty_configs" not in out.read_text(encoding="utf-8")
    assert out.read_text(encoding="utf-8") == (AM / "alertmanager.yml").read_text(encoding="utf-8")

    r, out = _render(tmp_path / "slack", key=None, env_extra={"SLACK_WEBHOOK_URL": "https://hooks.example.invalid/x"})
    assert r.returncode == 0 and "slack_configs" in out.read_text(encoding="utf-8")

    r, out = _render(tmp_path / "both", key=CANARY_KEY, env_extra={"SLACK_WEBHOOK_URL": "https://hooks.example.invalid/x"})
    assert r.returncode == 0 and "pagerduty_configs" in out.read_text(encoding="utf-8")


def test_an_empty_key_file_is_not_a_choice_and_says_so(tmp_path: Path) -> None:
    r, out = _render(tmp_path, key="")
    assert r.returncode == 0, r.stderr
    assert "pagerduty_configs" not in out.read_text(encoding="utf-8")
    assert "pagerduty" in r.stderr.lower() and "empty" in r.stderr.lower()


def test_the_template_keeps_the_direct_route_and_the_inhibit_rules() -> None:
    pd = yaml.safe_load(TPL.read_text(encoding="utf-8"))
    slack = yaml.safe_load((AM / "alertmanager.slack.yml.tpl").read_text(encoding="utf-8"))
    assert pd["route"]["routes"][0] == slack["route"]["routes"][0]
    assert pd["inhibit_rules"] == slack["inhibit_rules"]
    assert _receivers(pd)["direct-chat"] == _receivers(slack)["direct-chat"]
    first = pd["route"]["routes"][0]
    assert first["receiver"] == "direct-chat" and first["continue"] is True


def _pd_url(out: Path) -> str:
    cfg = yaml.safe_load(out.read_text(encoding="utf-8"))
    (pd,) = [c for r in cfg["receivers"] for c in r.get("pagerduty_configs") or []]
    return pd["url"]


@pytest.mark.parametrize("region,url", [(None, US_URL), ("us", US_URL), ("us\n", US_URL), ("eu", EU_URL),
                                        ("eu\n", EU_URL)])
def test_the_region_picks_the_documented_events_endpoint(tmp_path: Path, region, url: str) -> None:
    r, out = _render(tmp_path, key=CANARY_KEY, region=region)
    assert r.returncode == 0, r.stderr
    assert _pd_url(out) == url
    assert CANARY_KEY not in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("region", ["mars", "EU ", "https://events.example.invalid/v2/enqueue", ""])
def test_any_other_region_is_not_a_choice_and_says_so(tmp_path: Path, region: str) -> None:
    r, out = _render(tmp_path, key=CANARY_KEY, region=region)
    assert r.returncode == 0, r.stderr
    assert "pagerduty_configs" not in out.read_text(encoding="utf-8")
    assert "region" in r.stderr.lower()
    assert "example.invalid" not in out.read_text(encoding="utf-8")

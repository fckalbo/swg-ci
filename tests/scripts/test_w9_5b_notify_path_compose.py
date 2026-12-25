"""W9-5b part 4 round 2 (FINDING W9-AM-NOTIFY-SILENT-DROP): what the sidecar reads to judge the alert
notices path, in real renders (``docker compose config`` only, never ``up``). Rulings R1, R2, R7 of
team/briefs/w9-5b-notify-signal.md. Written before the code.

- R1: ``SWG_AM_MGMT_EGRESS`` on sidecar-a is ``off`` from the PagerDuty module and ``on`` from
  Alertmanager's egress file, which the live step appends after it: the merge order is pinned, and
  ``on`` appears exactly where Alertmanager is on the bridge. sidecar-a stays off the bridge; the
  egress membership set does not change; no other service gets the marker or the flags.
- R2: the presence flags come from the same compose interpolation as Alertmanager's env: with
  ``SLACK_WEBHOOK_URL`` / ``ALERT_WEBHOOK_URL`` set, Alertmanager has the URL and sidecar-a has ``1``;
  unset, Alertmanager has an empty value and sidecar-a has ``""``. The sidecar's receiver choice
  matches what ``scripts/render-alertmanager-config.sh`` itself renders, run for real on every
  combination of key, region and flags.
- R7: the Lite pack and lab layout ``lite`` have neither the marker, the flags nor the volume, with
  the egress on or off (so the sidecar shows no row there). Lite renders are not changed (the W9-5
  and W9-5b Lite pins stay as they are).
"""

from __future__ import annotations

import itertools
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT))

from test_w9_1e_export_egress_layouts import _env_of, _nets_of, _render, live_egress_argv  # noqa: E402

PAGES = ["community", "business", "ha"]
EGRESS_NET = "mgmt-egress"
MARKER, SLACK, WEBHOOK = "SWG_AM_MGMT_EGRESS", "SWG_AM_SLACK_SET", "SWG_AM_WEBHOOK_SET"
OURS = (MARKER, SLACK, WEBHOOK)
VOLUME = "alertmanager_pagerduty"
SIDECAR_DIR = "/var/lib/swg/alertmanager-pagerduty"
MEMBERS = {"siem-exporter", "keycloak", "keycloak-init", "mail-engine", "alertmanager"}
RENDER = ROOT / "scripts/render-alertmanager-config.sh"
AM_DIR = ROOT / "monitoring/alertmanager"


@pytest.fixture(scope="module")
def compose_env() -> dict[str, str]:
    if not shutil.which("docker"):
        pytest.fail("docker CLI required to render the layouts (docker compose config); cannot verify")
    from compose_config_test import build_compose_test_env

    env = build_compose_test_env()
    for name in ("SLACK_WEBHOOK_URL", "ALERT_WEBHOOK_URL"):
        env.pop(name, None)  # an ambient value from the shell never decides a render here
    return env


def _lab_lite(env: dict[str, str], *, egress: bool) -> dict[str, Any]:
    from compose_config_test import compose_argv_with_env_file, deploy_print_compose_argv, run_compose_config

    argv = [*compose_argv_with_env_file(deploy_print_compose_argv(layout="lite")), "--profile", "sso"]
    return run_compose_config(live_egress_argv(argv) if egress else argv, env)


@pytest.fixture(scope="module")
def live(compose_env) -> dict[str, dict[str, Any]]:
    out = {layout: _render(layout, compose_env) for layout in [*PAGES, "community-lite"]}
    out["lab-lite"] = _lab_lite(compose_env, egress=True)
    return out


@pytest.fixture(scope="module")
def stored(compose_env) -> dict[str, dict[str, Any]]:
    out = {layout: _render(layout, compose_env, egress=False) for layout in [*PAGES, "community-lite"]}
    out["lab-lite"] = _lab_lite(compose_env, egress=False)
    return out


def _mounts_volume(spec: dict[str, Any]) -> bool:
    return any(
        isinstance(v, dict) and v.get("type") == "volume" and v.get("source") == VOLUME and v.get("target") == SIDECAR_DIR
        for v in (spec or {}).get("volumes") or []
    )


# ---------- R1: the marker, the merge order, the bridge ----------


@pytest.mark.parametrize("layout", PAGES)
def test_the_marker_is_on_exactly_where_alertmanager_is_on_the_bridge(live, stored, layout: str) -> None:
    for name, cfg, want in (("live", live, "on"), ("stored", stored, "off")):
        services = cfg[layout]["services"]
        sc = services["sidecar-a"]
        assert _env_of(sc).get(MARKER) == want, f"{layout} {name}: {MARKER}={_env_of(sc).get(MARKER)!r}"
        on_bridge = EGRESS_NET in _nets_of(services["alertmanager"])
        assert on_bridge is (want == "on"), f"{layout} {name}: alertmanager on the bridge={on_bridge}"
        assert _mounts_volume(sc), f"{layout} {name}: sidecar-a mounts the PagerDuty volume at {SIDECAR_DIR}"


@pytest.mark.parametrize("layout", PAGES)
def test_sidecar_a_stays_off_the_bridge_and_the_members_do_not_change(live, layout: str) -> None:
    services = live[layout]["services"]
    assert EGRESS_NET not in _nets_of(services["sidecar-a"]), f"{layout}: sidecar-a joined the bridge"
    members = {n for n, s in services.items() if EGRESS_NET in _nets_of(s)}
    assert members == MEMBERS, f"{layout}: members {sorted(members)}"


@pytest.mark.parametrize("layout", PAGES)
def test_only_sidecar_a_gets_the_marker_and_the_flags(live, stored, layout: str) -> None:
    for cfg in (live, stored):
        for name, spec in cfg[layout]["services"].items():
            env = _env_of(spec)
            got = [k for k in OURS if k in env]
            assert got == ([*OURS] if name == "sidecar-a" else []), f"{layout}: {name} has {got}"


def test_the_marker_lines_sit_in_the_two_files_the_step_uses() -> None:
    """``off`` in the module (every pack but the Lite pack, and lab layout lite), ``on`` in Alertmanager's
    egress file, which the live step appends after the module (merge order: the later file wins)."""
    module = (ROOT / "compose/modules/alertmanager-pagerduty.yml").read_text(encoding="utf-8")
    overlay = (ROOT / "compose/overlays/mgmt-egress-alertmanager.yml").read_text(encoding="utf-8")
    assert f"- {MARKER}=off" in module and f"{MARKER}=on" not in module
    assert f"- {MARKER}=on" in overlay and f"{MARKER}=off" not in overlay
    assert f"- {SLACK}=${{SLACK_WEBHOOK_URL:+1}}" in module
    assert f"- {WEBHOOK}=${{ALERT_WEBHOOK_URL:+1}}" in module


# ---------- R7: the Lite pack and lab layout lite ----------


@pytest.mark.parametrize("layout", ["community-lite", "lab-lite"])
def test_lite_has_no_marker_no_flags_and_no_volume(live, stored, layout: str) -> None:
    for name, cfg in (("live", live), ("stored", stored)):
        services = cfg[layout]["services"]
        sc = services["sidecar-a"]
        env = _env_of(sc)
        assert [k for k in OURS if k in env] == [], f"{layout} {name}: {sorted(k for k in OURS if k in env)}"
        assert not _mounts_volume(sc), f"{layout} {name}: the Lite sidecar mounts the PagerDuty volume"
        assert EGRESS_NET not in _nets_of(services["alertmanager"]), f"{layout} {name}: Alertmanager on the bridge"


# ---------- R2: the flags come from Alertmanager's own env source ----------


@pytest.mark.parametrize(
    "slack,webhook",
    [("https://hooks.example.invalid/services/x", ""), ("", "https://siem.example.invalid/hook"),
     ("https://hooks.example.invalid/services/x", "http://alert-webhook-sink:9098/alerts"), ("", "")],
    ids=["slack", "webhook", "both", "neither"],
)
def test_the_flags_are_tied_to_alertmanagers_env(compose_env, slack: str, webhook: str) -> None:
    env = {**compose_env, "SLACK_WEBHOOK_URL": slack, "ALERT_WEBHOOK_URL": webhook}
    services = _render("community", env, egress=False)["services"]
    am, sc = _env_of(services["alertmanager"]), _env_of(services["sidecar-a"])
    assert am.get("SLACK_WEBHOOK_URL") == slack and am.get("ALERT_WEBHOOK_URL") == webhook, "Alertmanager's own env"
    assert sc.get(SLACK) == ("1" if slack else ""), f"slack flag {sc.get(SLACK)!r}"
    assert sc.get(WEBHOOK) == ("1" if webhook else ""), f"webhook flag {sc.get(WEBHOOK)!r}"
    for value in (slack, webhook):
        if value:
            assert value not in "\n".join(f"{k}={v}" for k, v in sc.items()), "a URL reached the sidecar"


# ---------- R2: the sidecar's choice is the render script's ----------


def _run_render(tmp: Path, *, key: str | None, region: str | None, slack: str, webhook: str) -> str:
    """The real script, with /etc/alertmanager moved into ``tmp`` and the final exec replaced."""
    etc = tmp / "etc"
    (etc / "pagerduty").mkdir(parents=True)
    for name in ("alertmanager.yml", "alertmanager.slack.yml.tpl", "alertmanager.webhook.yml.tpl",
                 "alertmanager.pagerduty.yml.tpl"):
        shutil.copy(AM_DIR / name, etc / name)
    if key is not None:
        (etc / "pagerduty/routing.key").write_text(key, encoding="ascii")
    if region is not None:
        (etc / "pagerduty/region").write_text(region, encoding="ascii")
    text = RENDER.read_text(encoding="utf-8")
    head, sep, _tail = text.partition("exec /bin/alertmanager")
    assert sep, "the render script still ends by starting Alertmanager"
    script = tmp / "render.sh"
    script.write_text(head.replace("/etc/alertmanager", str(etc)), encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "SLACK_WEBHOOK_URL": slack, "ALERT_WEBHOOK_URL": webhook}
    proc = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    out = (etc / "alertmanager.runtime.yml").read_text(encoding="utf-8")
    if "pagerduty_configs:" in out:
        return "pagerduty"
    if "slack_configs:" in out:
        return "slack"
    if "name: webhook-pilot" in out:
        return "webhook"
    assert out == (AM_DIR / "alertmanager.yml").read_text(encoding="utf-8"), "an unknown render"
    return "none"


CASES = list(itertools.product(
    [None, "", "A" * 32],  # key: missing, empty, saved
    [None, "us", "eu", "us\n", "mars", "US"],  # region file
    ["", "https://hooks.example.invalid/x"],
    ["", "http://alert-webhook-sink:9098/alerts"],
))


def test_the_sidecar_picks_what_the_render_script_renders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.mail import pagerduty
    from sidecar.app.notifications import notify_path

    for i, (key, region, slack, webhook) in enumerate(CASES):
        case = tmp_path / f"c{i}"
        rendered = _run_render(case, key=key, region=region, slack=slack, webhook=webhook)
        monkeypatch.setattr(pagerduty, "KEY_DIR", case / "etc/pagerduty")
        monkeypatch.setenv(SLACK, "1" if slack else "")
        monkeypatch.setenv(WEBHOOK, "1" if webhook else "")
        picked = notify_path.outbound_receiver() or "none"
        assert picked == rendered, f"key={key!r} region={region!r} slack={bool(slack)} webhook={bool(webhook)}"

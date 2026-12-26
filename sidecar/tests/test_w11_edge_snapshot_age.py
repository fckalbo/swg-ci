"""W11 (b): EdgePolicySnapshotStale can fire (RULING (CTO) W11 FACTS (b), P2).

The builder sets ``swg_edge_snapshot_age_seconds`` only when it writes ``current.json`` (a build, or the
leader's unchanged-content heartbeat every ``EDGE_POLICY_SNAPSHOT_SECONDS``, 600 s on the compose layouts),
so the gauge stayed near 0 and the alert never fired. The ``/metrics`` handler now sets it from the
``built_at`` on disk at every scrape; ``livemax`` takes the max across live workers, so a frozen leader
value cannot hide the real age.

* A scrape after an old ``current.json`` reports its age; a fresh one brings it back down.
* Round 3 (FINDING W11-AGE-FREEZES-WHEN-UNREADABLE): the scrape sets min(A, U). A is the age of ``current.json``
  when it reads ready with a parseable ``built_at``, else infinite (missing, not ready, no ``built_at``, unparseable,
  any exception); U is the seconds since this sidecar process started (the gunicorn master's start under
  ``preload_app``, never the first scrape). So an age that cannot be read reads U and fires, and a fresh start
  counts from the start. One warning per unreadable streak, with the reason, no file content.
* A refresh that raises never fails the scrape and never keeps the old value: the gauge reads U.
* The threshold sits above one heartbeat and fires before the filter's classify token can run out
  (``classify_service_token.py``: kept while it has the interval + Envoy's drain + skew left).
* The rule, its customer pack copy and its promtool case.
* Round 2: the bell files it under System, like EdgePolicyChangeLag, with a what-to-do in plain words.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.classify_service_token import ENVOY_DRAIN_SECONDS
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.notifications import inbox, preferences
from sidecar.app.util.timezone import utc_now

REPO = Path(__file__).resolve().parents[2]
PROM = REPO / "monitoring" / "prometheus"
ALERT = "EdgePolicySnapshotStale"
AGE = "swg_edge_snapshot_age_seconds"
CASE = REPO / "tests/prometheus/alert-rules-w11-edge-age.test.yml"
SUMMARY = "Gateway policy has not been checked for 15 minutes, or its age cannot be read"
DESCRIPTION = (
    "The appliance has not built or re-checked the gateways' policy for more than 15 minutes (it does so every "
    "10 minutes), or it cannot read when it last did. New allow and block changes may not reach the gateways, and the gateways' sign-in to the "
    "appliance is no longer renewed: once it runs out, sites the gateways must check with the appliance are "
    "blocked. Check the sidecar log for edge_policy_snapshot and the Redis build lock (swg:edge_snapshot:build:*)."
)
GUIDANCE_FIRST = (
    "The appliance rebuilds or re-checks the gateways' policy every 10 minutes, and that has stopped, or the "
    "appliance cannot read when it last did."
)
# The gauge's value before each scrape test: a scrape that leaves the gauge as it is still reads this.
UNTOUCHED = 4242.0
# A long-running sidecar: the age on disk is the smaller of the two.
LONG_UPTIME = 10**6
# Written into current.json by the unreadable cases: it must never reach a log line.
MARKER = "CONTENT-MARKER-7f3a"


def _uptime(monkeypatch: pytest.MonkeyPatch, seconds: float) -> None:
    """This sidecar process started ``seconds`` ago: the start stamp U counts from."""
    monkeypatch.setattr(sb, "_PROCESS_STARTED_AT", time.time() - seconds, raising=False)


def _age_warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        r
        for r in caplog.records
        if r.levelno == logging.WARNING and "edge_policy_snapshot" in r.getMessage() and AGE in r.getMessage()
    ]


@pytest.fixture
def policy_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Edge policy on (conftest turns it off), its directory a temp one, the gauge at a known value."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    _uptime(monkeypatch, LONG_UPTIME)
    sb.swg_edge_snapshot_age_seconds.set(UNTOUCHED)
    yield tmp_path
    sb.swg_edge_snapshot_age_seconds.set(0.0)


def _write_current(policy_dir: Path, age_seconds: float) -> None:
    built_at = (utc_now() - timedelta(seconds=age_seconds)).isoformat()
    manifest = {"version": 7, "built_at": built_at, "content_hash": "ab" * 32, "policy_generation": 3}
    (policy_dir / "current.json").write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")


def _scrape(client: TestClient) -> float:
    """``GET /metrics`` answers 200; the age it reports (the max over the samples, as ``max without (pid)``)."""
    r = client.get("/metrics")
    assert r.status_code == 200, (r.status_code, r.text[:200])
    values = [
        s.value
        for fam in text_string_to_metric_families(r.text)
        if fam.name == AGE
        for s in fam.samples
        if s.name == AGE
    ]
    assert values, f"the scrape carries no {AGE} sample"
    return max(values)


# ---- the age at scrape time ----


def test_a_scrape_reports_the_age_of_current_json_on_disk(policy_dir: Path) -> None:
    """Red before W11 (b): the scrape read the gauge the builder last set (0 after a heartbeat)."""
    sb.swg_edge_snapshot_age_seconds.set(0.0)  # what the leader set at its last heartbeat
    _write_current(policy_dir, 1000)
    client = TestClient(app_main.app)
    age = _scrape(client)
    assert 1000 <= age < 1030, age
    # A fresh build or heartbeat on disk brings the next scrape back down.
    _write_current(policy_dir, 0)
    assert _scrape(client) < 30


def test_a_readable_age_wins_over_a_long_uptime(policy_dir: Path) -> None:
    _write_current(policy_dir, 100)
    assert 100 <= _scrape(TestClient(app_main.app)) < 130


# case -> the reason the warning names
UNREADABLE = {
    "missing": "missing",
    "not-json": "not ready",
    "not-an-object": "not ready",
    "ready-false": "not ready",
    "no-built-at": "no built_at",
    "bad-built-at": "unparseable built_at",
    "read-raises": "PermissionError",
}


def _make_unreadable(case: str, policy_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    current = policy_dir / "current.json"
    if case == "missing":
        current.unlink()
    elif case == "not-json":
        current.write_text("{not json " + MARKER, encoding="utf-8")
    elif case == "not-an-object":
        current.write_text(json.dumps([MARKER]), encoding="utf-8")
    elif case == "ready-false":
        monkeypatch.setattr(sb, "read_snapshot_status", lambda tenant_id="global": {"ready": False, "reason": MARKER})
    elif case == "no-built-at":
        current.write_text(json.dumps({"version": 7, "note": MARKER}), encoding="utf-8")
    elif case == "bad-built-at":
        current.write_text(json.dumps({"version": 7, "built_at": MARKER}), encoding="utf-8")
    elif case == "read-raises":

        def _raise(tenant_id: str = "global") -> dict:
            raise PermissionError(13, "Permission denied", str(current))

        monkeypatch.setattr(sb, "read_snapshot_status", _raise)
    else:
        raise AssertionError(case)


@pytest.mark.parametrize("case", sorted(UNREADABLE))
def test_an_age_that_cannot_be_read_reads_the_uptime(
    policy_dir: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, case: str
) -> None:
    """Red before round 3: the gauge kept its last value (here about 0), so the alert could not fire."""
    _uptime(monkeypatch, 2000)
    _write_current(policy_dir, 0)
    client = TestClient(app_main.app)
    with caplog.at_level(logging.WARNING):
        assert _scrape(client) < 30  # readable: the real age, and a readable streak
        _make_unreadable(case, policy_dir, monkeypatch)
        for _ in range(3):
            assert 2000 <= _scrape(client) < 2030  # 200, U, never the last value
    warnings = _age_warnings(caplog)
    assert len(warnings) == 1, [r.getMessage() for r in warnings]  # one per streak, not one per scrape
    message = warnings[0].getMessage()
    assert f"({UNREADABLE[case]})" in message, message
    assert warnings[0].exc_info is None
    assert not [r for r in caplog.records if MARKER in r.getMessage()]  # no file content in any log line


def test_one_warning_per_unreadable_streak(
    policy_dir: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _uptime(monkeypatch, 2000)
    _write_current(policy_dir, 0)
    client = TestClient(app_main.app)
    with caplog.at_level(logging.WARNING):
        assert _scrape(client) < 30
        (policy_dir / "current.json").unlink()
        assert 2000 <= _scrape(client) < 2030
        assert 2000 <= _scrape(client) < 2030
        assert len(_age_warnings(caplog)) == 1
        _write_current(policy_dir, 0)  # readable again: the streak ends
        assert _scrape(client) < 30
        (policy_dir / "current.json").unlink()  # a new streak, logged once more
        assert 2000 <= _scrape(client) < 2030
        assert len(_age_warnings(caplog)) == 2, [r.getMessage() for r in _age_warnings(caplog)]


def test_a_fresh_start_counts_from_the_process_start(policy_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A healthy box whose leader builds within 15 minutes of a start never alerts."""
    _uptime(monkeypatch, 30)
    client = TestClient(app_main.app)
    assert 30 <= _scrape(client) < 40  # current.json missing (a new volume): the uptime
    _write_current(policy_dir, 10 * 3600)  # one left from before a long downtime
    assert 30 <= _scrape(client) < 40  # min(36000, 30)
    _write_current(policy_dir, 0)  # the leader's first build
    assert _scrape(client) < 5


def test_a_refresh_that_raises_never_fails_the_scrape_and_reads_the_uptime(
    policy_dir: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The belt in main.py: the refresh does not raise; if it ever does, the gauge reads U, not the old value."""
    real = getattr(sb, "refresh_snapshot_age_at_scrape", None)
    fail = {"on": False}

    def _refresh() -> None:
        if fail["on"]:
            raise RuntimeError("refresh broke")
        assert real is not None
        real()

    monkeypatch.setattr(sb, "refresh_snapshot_age_at_scrape", _refresh, raising=False)
    _uptime(monkeypatch, 2000)
    _write_current(policy_dir, 0)
    client = TestClient(app_main.app)
    with caplog.at_level(logging.WARNING):
        fail["on"] = True
        for _ in range(3):
            assert 2000 <= _scrape(client) < 2030  # 200, U
        assert len(_age_warnings(caplog)) == 1, [r.getMessage() for r in _age_warnings(caplog)]
        message = _age_warnings(caplog)[0].getMessage()
        assert "RuntimeError" in message and _age_warnings(caplog)[0].exc_info is None
        # It works again, then fails again: a new failure, logged once more.
        fail["on"] = False
        assert _scrape(client) < 30
        fail["on"] = True
        assert 2000 <= _scrape(client) < 2030
        assert len(_age_warnings(caplog)) == 2, [r.getMessage() for r in _age_warnings(caplog)]


# What the gunicorn master does under preload_app (gunicorn_conf.py): import main, then fork the workers
# (and re-fork them after --max-requests). No scrape happens here.
_STAMP_PROBE = r"""
import json, os, sys, time
import psutil
before_import = time.time()
from sidecar.app import main
sb = sys.modules.get("sidecar.app.edge_policy.snapshot_builder")
time.sleep(1.5)
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    os.write(w, json.dumps({"stamp": sb._PROCESS_STARTED_AT, "created": psutil.Process().create_time(),
                            "uptime": sb.process_uptime_seconds()}).encode())
    os._exit(0)
os.close(w)
child = json.loads(os.read(r, 65536).decode())
os.waitpid(pid, 0)
print(json.dumps({"loaded": sb is not None, "stamp": sb._PROCESS_STARTED_AT, "created": psutil.Process().create_time(),
                  "before_import": before_import, "uptime": sb.process_uptime_seconds(), "child": child}))
"""


def test_the_start_stamp_is_the_process_start_not_the_first_scrape(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "TMPDIR": str(tmp_path),
        "PYTHONPATH": str(REPO),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.run(
        [sys.executable, "-c", _STAMP_PROBE], cwd=str(REPO), env=env, capture_output=True, text=True, timeout=300
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    # main imports snapshot_builder at the top, so under preload the master's import sets the stamp.
    assert out["loaded"] is True
    # The stamp is this process's start (psutil's create time, ~1 s resolution), before main was imported.
    assert abs(out["stamp"] - out["created"]) <= 1.0, out
    assert out["stamp"] <= out["before_import"] + 1.0, out
    # Nothing scraped, yet the uptime counts from the start: not the first scrape, not a lazy import.
    assert out["uptime"] >= 1.5, out
    # A forked worker counts from the master's start, not from its own (it started 1.5 s later).
    child = out["child"]
    assert child["stamp"] == out["stamp"], out
    assert child["created"] - out["stamp"] >= 1.0, out
    assert child["uptime"] >= 1.5, out


def test_no_refresh_when_edge_policy_is_off(policy_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", False)
    _write_current(policy_dir, 1000)
    assert _scrape(TestClient(app_main.app)) == UNTOUCHED


# ---- the rule ----


def _rule_in(path: Path) -> dict:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    found = [r for g in doc.get("groups") or [] for r in g.get("rules") or [] if r.get("alert") == ALERT]
    assert len(found) == 1, f"{path.relative_to(REPO)}: {len(found)} {ALERT} rules"
    return found[0]


def _seconds(duration: str) -> int:
    m = re.fullmatch(r"(\d+)([smh])", str(duration))
    assert m, duration
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]


def _threshold(rule: dict) -> int:
    m = re.fullmatch(rf"max without \(pid\) \({AGE}\) > (\d+)", " ".join(str(rule["expr"]).split()))
    assert m, rule["expr"]
    return int(m.group(1))


def test_the_rule_fires_after_fifteen_minutes_in_plain_words() -> None:
    rule = _rule_in(PROM / "alert-rules.yml")
    assert " ".join(str(rule["expr"]).split()) == f"max without (pid) ({AGE}) > 900"
    assert rule["for"] == "1m"
    assert rule["labels"] == {"severity": "warning"}
    assert rule["annotations"] == {"summary": SUMMARY, "description": DESCRIPTION}


def test_the_threshold_sits_between_one_heartbeat_and_the_token_run_out() -> None:
    """A healthy age reaches one interval; the classify token runs out no sooner than the interval +
    Envoy's drain (+ skew) after the last heartbeat. The alert must fire in between, ``for`` included."""
    rule = _rule_in(PROM / "alert-rules.yml")
    threshold, hold = _threshold(rule), _seconds(rule["for"])
    pattern = r"EDGE_POLICY_SNAPSHOT_SECONDS=\$\{EDGE_POLICY_SNAPSHOT_SECONDS:-(\d+)\}"
    intervals: list[int] = []
    for compose in ("docker-compose.yml", "docker-compose.lab-appliance.yml"):
        found = [int(v) for v in re.findall(pattern, (REPO / compose).read_text(encoding="utf-8"))]
        assert found, f"{compose}: no EDGE_POLICY_SNAPSHOT_SECONDS default"
        intervals += found
    # docker-compose.yml: sidecar-a and sidecar-b (the control sidecars that run the heartbeat).
    assert len(intervals) >= 3, intervals
    assert set(intervals) == {600}, intervals
    for interval in set(intervals):
        assert interval < threshold, (interval, threshold)
        assert threshold + hold < interval + ENVOY_DRAIN_SECONDS, (threshold, hold, interval, ENVOY_DRAIN_SECONDS)


def test_the_customer_pack_carries_the_same_rule() -> None:
    source = _rule_in(PROM / "alert-rules.yml")
    pack = _rule_in(REPO / "monitoring/integrations/prometheus-rules/amastan-rules.yml")
    keys = ("expr", "for", "labels", "annotations")
    assert {k: pack[k] for k in keys} == {k: source[k] for k in keys}
    for version in ("6.0", "7.0"):
        text = (REPO / f"monitoring/integrations/zabbix/amastan-template-{version}.yaml").read_text(encoding="utf-8")
        assert f"Amastan: {SUMMARY} ({ALERT})" in text, version
        assert f"Prometheus rule {ALERT} in monitoring/prometheus/alert-rules.yml (severity warning, for 1m)" in text


def test_the_alert_has_a_promtool_case() -> None:
    text = CASE.read_text(encoding="utf-8")
    assert "rule_files: [alert-rules.yml]" in text and f"alertname: {ALERT}" in text
    assert AGE in text
    doc = yaml.safe_load(text)
    rule = _rule_in(PROM / "alert-rules.yml")
    fired = quiet = 0
    for case in doc["tests"]:
        series = [s["series"] for s in case["input_series"]]
        assert all(s.startswith(AGE + "{") and 'pid="' in s for s in series), series
        for check in case["alert_rule_test"]:
            assert check["alertname"] == ALERT
            for alert in check["exp_alerts"]:
                fired += 1
                assert "pid" not in alert["exp_labels"], alert  # max without (pid)
                assert alert["exp_labels"]["severity"] == "warning"
                assert alert["exp_annotations"] == rule["annotations"]
            quiet += not check["exp_alerts"]
    # 1000 held, and two pids (0 and 1000), fire; 650 and a fresh 0 stay quiet.
    assert fired >= 2 and quiet >= 3, (fired, quiet)
    # Round 3: an unreadable age after a long uptime (U jumps in) fires; a fresh start (U rising) stays quiet.
    by_name = {c["name"].split(":")[0]: c for c in doc["tests"]}
    jump = by_name["unreadable after a long uptime"]
    assert [s["values"] for s in jump["input_series"]] == ["100x2 86400x4"], jump
    assert any(check["exp_alerts"] for check in jump["alert_rule_test"]), jump
    fresh = by_name["fresh start"]
    assert [s["values"] for s in fresh["input_series"]] == ["0+60x10"], fresh
    assert all(not check["exp_alerts"] for check in fresh["alert_rule_test"]), fresh


# ---- round 2: the bell row ----


def test_the_bell_files_the_alert_under_system() -> None:
    """Availability, like EdgePolicyChangeLag (test_pf26_r3.py): not the unknown-warning default, security."""
    assert preferences.category_for(ALERT, "warning") == "system"
    assert preferences._NAME_CATEGORY[ALERT] == "system"


def test_the_bell_row_says_what_to_do_in_plain_words() -> None:
    assert ALERT in inbox.GUIDANCE
    title, todo = inbox.GUIDANCE[ALERT]
    assert "15 minutes" in title, title
    assert todo.startswith(GUIDANCE_FIRST), todo  # round 3: or it cannot read when it last did
    assert "System › Service status" in todo, todo
    assert "Amastan support" in todo, todo  # W8 honesty: who to ask when the services are running
    # No container or service names for the admin (lead, round 2), in the what-to-do or the title.
    for text in (todo, title):
        assert not [w for w in ("sidecar", "redis", "envoy", "edge_policy") if w in text.lower()], text

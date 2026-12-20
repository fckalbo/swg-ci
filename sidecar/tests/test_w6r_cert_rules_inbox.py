"""W6R-CERT: the renewal-failure alert, the certificate-manager-down alert and the :8443 expiry
alerts are wired where they can fire, say what to do in plain words, and raise one inbox row per
cause. The behaviour of the rules themselves is proven by promtool
(tests/prometheus/alert-rules-w6r-cert.test.yml, run by tests/scripts/test_alert_rules_promtool_live.py).

Static checks (no Prometheus needed):
- the rules live in monitoring/prometheus/alert-rules-w6r-cert.yml, loaded by every Prometheus
  configuration that scrapes the certificate manager and by no other (an ``absent()`` rule on a
  layout without the certificate manager would fire for ever) and mounted wherever those
  configurations are mounted;
- CertRotationFailed (the flapping counter rule) is replaced, not kept beside CertRenewalFailing:
  the inbox keeps one row per Alertmanager alert, so both would be two rows for one cause;
- the :8443 bands are the auto-renewed leaves' bands, and the 7-day thresholds are unchanged;
- each new alert has inbox guidance and is a System notification (immediate, locked), like the
  rule it replaces.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from sidecar.app.notifications import inbox
from sidecar.app.notifications.preferences import category_for

ROOT = Path(__file__).resolve().parents[2]
PROM = ROOT / "monitoring" / "prometheus"
RULES = PROM / "alert-rules.yml"
FRAGMENT_NAME = "alert-rules-w6r-cert.yml"
FRAGMENT = PROM / FRAGMENT_NAME
PROMETHEUS_CONFIGS = (
    PROM / "prometheus.yml",
    PROM / "prometheus-standard.yml",
    PROM / "prometheus-ha.yml",
    ROOT / "deploy" / "k8s" / "config" / "prometheus-k8s.yaml",
)
NEW_ALERTS = (
    "CertRenewalFailing",
    "CertRotatorDown",
    "DeviceControlPlaneCertificateExpiryWarning",
    "DeviceControlPlaneCertificateExpiryCritical",
    "DeviceControlPlaneCertificateUnreadable",
)


class _ComposeLoader(yaml.SafeLoader):
    """Compose files use ``!override`` / ``!reset``: read the node under the tag."""


def _tagged(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _tagged)


def _rules(path: Path) -> dict[str, dict]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    out: dict[str, dict] = {}
    for group in doc.get("groups") or []:
        for rule in group.get("rules") or []:
            if "alert" in rule:
                out[rule["alert"]] = rule
    return out


def _fragment_rules() -> dict[str, dict]:
    assert FRAGMENT.is_file(), f"missing {FRAGMENT.relative_to(ROOT)}"
    return _rules(FRAGMENT)


def _scrapes_cert_rotator(cfg: dict) -> bool:
    return any(job.get("job_name") == "cert-rotator" for job in cfg.get("scrape_configs") or [])


def test_fragment_is_loaded_exactly_where_the_certificate_manager_is_scraped() -> None:
    scraped, wrong = [], []
    for path in PROMETHEUS_CONFIGS:
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
        loads = any(str(f).endswith("/" + FRAGMENT_NAME) for f in cfg.get("rule_files") or [])
        if _scrapes_cert_rotator(cfg):
            scraped.append(path.name)
            if not loads:
                wrong.append(f"{path.relative_to(ROOT)} scrapes cert-rotator but does not load {FRAGMENT_NAME}")
        elif loads:
            wrong.append(f"{path.relative_to(ROOT)} has no cert-rotator job: {FRAGMENT_NAME} would fire for ever")
    assert {"prometheus-ha.yml", "prometheus-standard.yml"} <= set(scraped), scraped
    assert not wrong, "\n".join(wrong)


def _compose_files() -> list[Path]:
    files = sorted(ROOT.glob("docker-compose*.yml")) + sorted((ROOT / "compose").rglob("*.yml"))
    return [p for p in files if "archive" not in p.parts]


def test_every_compose_mount_of_a_rotator_scraping_config_also_mounts_the_fragment() -> None:
    target = f"/etc/prometheus/{FRAGMENT_NAME}"
    checked, missing = 0, []
    for path in _compose_files():
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}
        for name, svc in (doc.get("services") or {}).items():
            vols = [str(v) for v in (svc or {}).get("volumes") or []]
            if not any(re.search(r"prometheus-(ha|standard)\.yml:/etc/prometheus/prometheus\.yml", v) for v in vols):
                continue
            checked += 1
            if not any(v.split(":")[0].endswith("monitoring/prometheus/" + FRAGMENT_NAME) and f":{target}" in v for v in vols):
                missing.append(f"{path.relative_to(ROOT)} service {name}")
    assert checked >= 2, "expected the HA (docker-compose.yml) and standard (compose/layout/standard.yml) mounts"
    assert not missing, f"mounts omit {FRAGMENT_NAME}:\n" + "\n".join(missing)


def test_the_flapping_counter_rule_is_replaced_not_duplicated() -> None:
    every = {**_rules(RULES)}
    for path in sorted(PROM.glob("alert-rules*.yml")):
        every.update(_rules(path))
    assert "CertRotationFailed" not in every, (
        "CertRotationFailed (increase(...[5m]) on a 30-minute check) flaps, and beside "
        "CertRenewalFailing it is a second inbox row for the same failure"
    )
    frag = _fragment_rules()
    for name in NEW_ALERTS:
        assert name in frag, f"{name} missing from {FRAGMENT_NAME}"
    assert "swg_cert_renewal_failing" in frag["CertRenewalFailing"]["expr"]
    down = frag["CertRotatorDown"]["expr"]
    assert 'up{job="cert-rotator"}' in down and "absent(" in down, down
    assert frag["CertRotatorDown"].get("for") == "35m"


def _thresholds(expr: str) -> tuple[float | None, float | None]:
    lt = re.findall(r"(?<![<>=!])<\s*([0-9.]+)", expr)
    le = re.findall(r"<=\s*([0-9.]+)", expr)
    return (float(lt[0]) if lt else None, float(le[0]) if le else None)


def test_device_control_plane_bands_are_lifetime_shares_never_looser_than_the_auto_floors() -> None:
    """CTO ruling round 2: nothing renews :8443 while the stack runs, so it takes the bands of a
    certificate nobody renews (30 % / 10 % of its lifetime, as the imported Admin UI case) with the
    auto-renew floors as the minimum. The behaviour is proven by promtool; this pins the wiring."""
    base = _rules(RULES)
    frag = _fragment_rules()
    warn_floor = _thresholds(base["CertificateExpiryWarning"]["expr"])[0]
    crit_floor = _thresholds(base["CertificateExpiryCritical"]["expr"])[1]
    lifetime = "swg_device_control_plane_cert_lifetime_days"
    for kind, share, floor in (("Warning", "0.30", warn_floor), ("Critical", "0.10", crit_floor)):
        dev = frag[f"DeviceControlPlaneCertificateExpiry{kind}"]
        expr = " ".join(dev["expr"].split())
        assert "swg_device_control_plane_cert_days_to_expiry >= 0" in expr, expr
        assert f"{lifetime} * {share}" in expr, f"{kind}: no {share} share of the :8443 lifetime: {expr}"
        found = _thresholds(expr)[0 if kind == "Warning" else 1]
        assert found == pytest.approx(floor), f"{kind}: the auto floor {floor} must stay the minimum: {expr}"
        assert dev.get("for") == base[f"CertificateExpiry{kind}"].get("for")
        assert dev["labels"]["severity"] == base[f"CertificateExpiry{kind}"]["labels"]["severity"]
    unreadable = frag["DeviceControlPlaneCertificateUnreadable"]
    assert "swg_device_control_plane_cert_days_to_expiry < 0" in unreadable["expr"]


DEVICE_ALERTS = (
    "DeviceControlPlaneCertificateExpiryWarning",
    "DeviceControlPlaneCertificateExpiryCritical",
    "DeviceControlPlaneCertificateUnreadable",
)
# CTO ruling round 2: the one action that works (prep_tls re-issues the leaf at stack start once
# the warning can fire); never a console button (none exists). Round 3: `amastan-priv
# stack-restart` is refused over SSH (packaging/host/bin/amastan-ssh-gate: console-only verb), so
# the customer is told only to restart the appliance (amastan-stack.service starts at boot).
RESTART_ADVICE = "Restart the appliance: its start re-issues the certificate from the same CA."


@pytest.mark.parametrize("name", DEVICE_ALERTS)
def test_device_control_plane_advice_names_the_restart_that_works(name: str) -> None:
    _title, todo = inbox.guidance(name)
    description = _fragment_rules()[name]["annotations"]["description"]
    for where, text in (("inbox guidance", todo), ("alert description", description)):
        assert RESTART_ADVICE in text, f"{name} {where} must say: {RESTART_ADVICE!r}; got {text!r}"
        # Round 1 said a start re-issues it only in its last day: a restart at the warning did nothing.
        assert "less than a day" not in text, f"{name} {where} still points at the one-day re-issue: {text!r}"
        # A command the operator cannot run is no advice (refused over SSH; no customer shell).
        assert "amastan-priv" not in text and "stack-restart" not in text, (
            f"{name} {where} names a command the operator cannot run: {text!r}"
        )


def test_seven_day_thresholds_are_unchanged() -> None:
    base = _rules(RULES)
    assert _thresholds(base["CertificateExpiryWarning"]["expr"])[0] == pytest.approx(6.979166666666667)
    assert _thresholds(base["CertificateExpiryCritical"]["expr"])[1] == pytest.approx(3.0)
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = compose.split("\n  cert-rotator:\n", 1)[1].split("\n  mail-engine:\n", 1)[0]
    assert "- ROTATE_BEFORE_DAYS=7\n" in block and "- CHECK_INTERVAL_SECONDS=1800\n" in block


@pytest.mark.parametrize("name", NEW_ALERTS)
def test_new_alert_has_plain_inbox_guidance_and_is_a_system_notification(name: str) -> None:
    title, todo = inbox.guidance(name)
    assert name in inbox.GUIDANCE, f"no inbox guidance for {name}"
    assert title and title != name and len(todo) > 40, (title, todo)
    assert category_for(name, "warning") == "system", "certificate renewal problems are System (immediate, locked)"


def test_removed_rule_has_no_leftover_guidance() -> None:
    assert "CertRotationFailed" not in inbox.GUIDANCE

"""W9-3: the Zabbix templates match the Prometheus alert rules one for one (docs/design/w9-3-zabbix.md).

The rule set is read from ``monitoring/prometheus/alert-rules*.yml`` on every run, never counted
by hand: a rule added there (for example by the W6 ``fix/w6f-ai-weights`` branch) fails this test
until ``scripts/integrations/gen_zabbix_template.py`` is run again.

Also: every trigger has a mapped severity, no token or password is in either YAML, no
skip-verify, the HTTP items poll no faster than 60 s (default 300 s), and the component status
classes in the template are the ones the Nagios check uses.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
RULE_DIR = REPO / "monitoring" / "prometheus"
ZBX_DIR = REPO / "monitoring" / "integrations" / "zabbix"
TEMPLATES = {
    "6.0": ZBX_DIR / "amastan-template-6.0.yaml",
    "7.0": ZBX_DIR / "amastan-template-7.0.yaml",
}
GENERATOR = REPO / "scripts" / "integrations" / "gen_zabbix_template.py"
CHECK = REPO / "monitoring" / "integrations" / "nagios" / "check_amastan.py"

# Brief: critical -> High, warning -> Warning, info -> Information.
SEVERITY = {"critical": "HIGH", "warning": "WARNING", "info": "INFO"}
ZABBIX_PRIORITIES = {"INFO", "WARNING", "AVERAGE", "HIGH", "DISASTER"}
# Triggers that are not a rule say where they read from (design note section 4).
NON_RULE_SOURCES = {"health_api", "alertmanager", "template", "snmp_trap"}
POLL_MACRO = "{$AMASTAN_POLL_INTERVAL}"
FLOOR_GUARD = "AMASTAN_POLL_FLOOR_GUARD"
FLOOR_SECONDS = 60
DEFAULT_SECONDS = 300


def rule_severities(rule_dir: Path) -> dict[str, str]:
    """Every alert rule in ``alert-rules*.yml`` under ``rule_dir``: name -> severity label."""
    files = sorted(rule_dir.glob("alert-rules*.yml"))
    assert files, f"no alert-rules*.yml under {rule_dir}"
    out: dict[str, str] = {}
    for path in files:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for group in doc.get("groups") or []:
            for rule in group.get("rules") or []:
                name = rule.get("alert")
                if not name:
                    continue  # recording rule
                assert name not in out, f"alert {name} defined twice ({path.name})"
                out[name] = str((rule.get("labels") or {}).get("severity") or "")
    return out


def _template(version: str) -> dict:
    path = TEMPLATES[version]
    assert path.is_file(), f"missing Zabbix {version} template: {path.relative_to(REPO)}"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _export(doc: dict) -> dict:
    return doc["zabbix_export"]


def _all_triggers(doc: dict) -> list[dict]:
    """Triggers and trigger prototypes, wherever the export format puts them."""
    exp = _export(doc)
    found: list[dict] = list(exp.get("triggers") or [])
    for tpl in exp.get("templates") or []:
        for item in tpl.get("items") or []:
            found.extend(item.get("triggers") or [])
        for rule in tpl.get("discovery_rules") or []:
            found.extend(rule.get("trigger_prototypes") or [])
            for proto in rule.get("item_prototypes") or []:
                found.extend(proto.get("trigger_prototypes") or [])
    return found


def _all_items(doc: dict) -> list[dict]:
    out: list[dict] = []
    for tpl in _export(doc).get("templates") or []:
        out.extend(tpl.get("items") or [])
        for rule in tpl.get("discovery_rules") or []:
            out.append(rule)
            out.extend(rule.get("item_prototypes") or [])
    return out


def _tags(obj: dict, name: str) -> list[str]:
    return [str(t.get("value") or "") for t in obj.get("tags") or [] if t.get("tag") == name]


def rule_triggers(doc: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for trig in _all_triggers(doc):
        for name in _tags(trig, "amastan_rule"):
            out.setdefault(name, []).append(trig)
    return out


def parity_diff(rule_dir: Path, doc: dict) -> tuple[set[str], set[str]]:
    """(rules with no trigger, triggers with no rule)."""
    rules = set(rule_severities(rule_dir))
    triggers = set(rule_triggers(doc))
    return rules - triggers, triggers - rules


def _seconds(raw: str) -> int:
    m = re.fullmatch(r"(\d+)([smhdw]?)", str(raw).strip())
    assert m, f"not a plain Zabbix interval: {raw!r}"
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]


def _macros(doc: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for tpl in _export(doc).get("templates") or []:
        for mac in tpl.get("macros") or []:
            out[mac["macro"]] = mac
    return out


def _scripts(obj: dict) -> list[str]:
    return [
        str(p)
        for step in obj.get("preprocessing") or []
        if step.get("type") == "JAVASCRIPT"
        for p in step.get("parameters") or []
    ]


@pytest.mark.parametrize("version", sorted(TEMPLATES))
def test_one_trigger_per_alert_rule(version: str) -> None:
    doc = _template(version)
    assert str(_export(doc)["version"]) == version
    missing, extra = parity_diff(RULE_DIR, doc)
    assert not missing, f"alert rules with no Zabbix {version} trigger: {sorted(missing)}"
    assert not extra, f"Zabbix {version} triggers for no alert rule: {sorted(extra)}"
    for name, trigs in rule_triggers(doc).items():
        assert len(trigs) == 1, f"{name}: {len(trigs)} triggers, expected one"


@pytest.mark.parametrize("version", sorted(TEMPLATES))
def test_fake_rule_in_a_copy_breaks_parity(version: str, tmp_path: Path) -> None:
    doc = _template(version)
    for path in RULE_DIR.glob("alert-rules*.yml"):
        shutil.copy(path, tmp_path / path.name)
    assert parity_diff(tmp_path, doc) == (set(), set())
    extra = tmp_path / "alert-rules.yml"
    extra.write_text(
        extra.read_text(encoding="utf-8")
        + "\n  - name: w9-3-parity-probe\n    rules:\n"
        + "      - alert: AmastanFakeParityRule\n        expr: vector(1)\n"
        + "        labels:\n          severity: warning\n",
        encoding="utf-8",
    )
    assert parity_diff(tmp_path, doc) == ({"AmastanFakeParityRule"}, set())


@pytest.mark.parametrize("version", sorted(TEMPLATES))
def test_every_trigger_has_a_mapped_severity(version: str) -> None:
    doc = _template(version)
    rules = rule_severities(RULE_DIR)
    for name, label in rules.items():
        assert label in SEVERITY, f"rule {name}: severity {label!r} has no Zabbix mapping"
    for name, trigs in rule_triggers(doc).items():
        assert trigs[0].get("priority") == SEVERITY[rules[name]], name
        assert _tags(trigs[0], "amastan_source") == ["alertmanager"], name
    for trig in _all_triggers(doc):
        assert trig.get("priority") in ZABBIX_PRIORITIES, trig.get("name")
        if not _tags(trig, "amastan_rule"):
            src = _tags(trig, "amastan_source")
            assert len(src) == 1 and src[0] in NON_RULE_SOURCES, trig.get("name")
        assert "{{" not in str(trig.get("name")), trig.get("name")


@pytest.mark.parametrize("version", sorted(TEMPLATES))
def test_no_token_password_or_skip_verify_in_yaml(version: str) -> None:
    doc = _template(version)
    raw = TEMPLATES[version].read_text(encoding="utf-8")
    assert "amst_" not in raw.lower(), "an API token is in the template"
    assert not re.search(r"(?im)^\s*(password|privatekey|ssl_key_password)\s*:\s*\S", raw)
    macros = _macros(doc)
    token = macros.get("{$AMASTAN_TOKEN}")
    assert token is not None, "token macro missing"
    assert token.get("type") == "SECRET_TEXT"
    assert not token.get("value"), "the token macro carries a value"
    for name, mac in macros.items():
        if re.search(r"TOKEN|PASSWORD|SECRET|COMMUNITY", name):
            assert not mac.get("value"), f"{name} carries a value"
    http_items = [i for i in _all_items(doc) if i.get("type") == "HTTP_AGENT"]
    assert http_items, "no HTTP agent item"
    for item in http_items:
        assert item.get("verify_peer") == "YES", item["key"]
        assert item.get("verify_host") == "YES", item["key"]
        assert item.get("follow_redirects") == "NO", item["key"]
        assert str(item["url"]).startswith("https://{$AMASTAN_MGMT_HOST}:{$AMASTAN_MGMT_PORT}/"), item["key"]
        headers = {h["name"]: h["value"] for h in item.get("headers") or []}
        assert headers.get("Authorization") == "Bearer {$AMASTAN_TOKEN}", item["key"]
    assert macros["{$AMASTAN_MGMT_PORT}"].get("value") == "8443"
    assert not re.search(r"verify_(peer|host)\s*:\s*'?NO", raw)
    assert "insecure" not in raw.lower()


@pytest.mark.parametrize("version", sorted(TEMPLATES))
def test_polling_floor_and_default(version: str) -> None:
    doc = _template(version)
    macros = _macros(doc)
    assert _seconds(macros[POLL_MACRO]["value"]) == DEFAULT_SECONDS
    items = _all_items(doc)
    polling = [i for i in items if i.get("type") not in ("DEPENDENT", "SNMP_TRAP")]
    assert polling, "no polling item"
    for item in polling:
        assert item.get("type") == "HTTP_AGENT", item["key"]
        delay = str(item.get("delay"))
        assert delay == POLL_MACRO or _seconds(delay) >= FLOOR_SECONDS, (item["key"], delay)
    dependent = [i for i in items if i.get("type") == "DEPENDENT"]
    assert dependent
    for item in dependent:
        scripts = _scripts(item)
        assert scripts and FLOOR_GUARD in scripts[0], f"{item['key']}: first step is not the 60 s floor guard"
    floor = [t for t in _all_triggers(doc) if _tags(t, "amastan_source") == ["template"]]
    assert any(f"<{FLOOR_SECONDS}" in str(t["expression"]).replace(" ", "") for t in floor)


@pytest.mark.parametrize("version", sorted(TEMPLATES))
def test_health_api_not_answering_trigger(version: str) -> None:
    doc = _template(version)
    names = [str(t.get("name")) for t in _all_triggers(doc) if _tags(t, "amastan_source") == ["health_api"]]
    hits = [n for n in names if "health API not answering" in n]
    assert len(hits) == 1, names


@pytest.mark.parametrize("version", sorted(TEMPLATES))
def test_component_status_classes_match_the_nagios_check(version: str) -> None:
    assert CHECK.is_file(), f"missing {CHECK.relative_to(REPO)}"
    spec = importlib.util.spec_from_file_location("w9_3_check_amastan", CHECK)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    doc = _template(version)
    protos = [
        p
        for tpl in _export(doc)["templates"]
        for rule in tpl.get("discovery_rules") or []
        for p in rule.get("item_prototypes") or []
    ]
    assert protos, "no component item prototype"
    script = "\n".join(s for p in protos for s in _scripts(p))
    for label, values in (
        ("OK", mod.OK_STATUSES),
        ("DOWN", mod.DOWN_STATUSES),
        ("OPTIONAL_GROUPS", mod.OPTIONAL_GROUPS),
    ):
        m = re.search(rf"var {label} = (\[[^\]]*\]);", script)
        assert m, f"{label} list missing from the status script"
        assert set(yaml.safe_load(m.group(1))) == set(values), label


def test_generator_output_matches_the_committed_templates() -> None:
    assert GENERATOR.is_file(), f"missing {GENERATOR.relative_to(REPO)}"
    proc = subprocess.run(
        [sys.executable, str(GENERATOR), "--check"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_generator_refuses_an_interval_below_the_floor(tmp_path: Path) -> None:
    assert GENERATOR.is_file(), f"missing {GENERATOR.relative_to(REPO)}"
    proc = subprocess.run(
        [sys.executable, str(GENERATOR), "--interval", "30", "--out-dir", str(tmp_path)],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode != 0
    assert "60" in proc.stderr
    assert not list(tmp_path.iterdir())

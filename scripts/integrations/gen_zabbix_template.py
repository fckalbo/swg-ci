#!/usr/bin/env python3
"""Generate the Amastan Zabbix 6.0 and 7.0 templates from the Prometheus alert rules (W9-3).

    python3 scripts/integrations/gen_zabbix_template.py            # write both templates
    python3 scripts/integrations/gen_zabbix_template.py --check    # exit 1 when they are out of date

One trigger per alert rule in monitoring/prometheus/alert-rules*.yml, read from Alertmanager through
the appliance (GET /admin/notifications); the Health rows (GET /api/dashboard/system-health) feed
their own component triggers. Design: docs/design/w9-3-zabbix.md. Needs PyYAML (already a sidecar
dependency). Output is deterministic (UUIDs derive from names): re-run after any rule change.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
RULE_DIR = REPO / "monitoring" / "prometheus"
OUT_DIR = REPO / "monitoring" / "integrations" / "zabbix"
CHECK = REPO / "monitoring" / "integrations" / "nagios" / "check_amastan.py"
VERSIONS = ("6.0", "7.0")

TEMPLATE = "Amastan AI-SWG by HTTP"
SNMP_TEMPLATE = "Amastan AI-SWG SNMP traps"
GROUP = "Templates/Applications"
VALUEMAP = "Amastan component status"

SEVERITY = {"critical": "HIGH", "warning": "WARNING", "info": "INFO"}
FLOOR_SECONDS = 60
DEFAULT_INTERVAL = 300

BASE_URL = "https://{$AMASTAN_MGMT_HOST}:{$AMASTAN_MGMT_PORT}"
HEALTH_KEY = "amastan.health.get"
ALERTS_KEY = "amastan.alerts.get"
TRAP_KEY = "snmptrap[{$AMASTAN_SNMP_TRAP_REGEX}]"

T1_NAME = "Amastan: health API not answering"
T1_EXPR = f"nodata(/{TEMPLATE}/{HEALTH_KEY},{{$AMASTAN_NODATA_PERIOD}})=1"

GUARD_JS = """// AMASTAN_POLL_FLOOR_GUARD: nothing is computed below the 60 s polling floor (docs/design/w9-3-zabbix.md).
var raw = '{$AMASTAN_POLL_INTERVAL}';
var m = /^(\\d+)([smhdw]?)$/.exec(raw);
var mult = {'': 1, s: 1, m: 60, h: 3600, d: 86400, w: 604800};
if (m === null || parseInt(m[1], 10) * mult[m[2]] < 60) {
    throw 'Amastan: the poll interval macro is ' + raw + ', not a plain interval of at least 60s; nothing is computed';
}
return value;"""

FLOOR_REPORT_JS = """// AMASTAN_POLL_FLOOR_GUARD report: the poll interval in seconds, 0 when it is not a plain interval.
var raw = '{$AMASTAN_POLL_INTERVAL}';
var m = /^(\\d+)([smhdw]?)$/.exec(raw);
var mult = {'': 1, s: 1, m: 60, h: 3600, d: 86400, w: 604800};
return m === null ? '0' : String(parseInt(m[1], 10) * mult[m[2]]);"""

READABLE_JS = """var d;
try {
    d = JSON.parse(value);
} catch (e) {
    return '0';
}
return (d && Object.prototype.toString.call(d.components) === '[object Array]') ? '1' : '0';"""

STALE_JS = """var d = JSON.parse(value);
return (d && d.stale_since) ? '1' : '0';"""

REACHABLE_JS = """var d;
try {
    d = JSON.parse(value);
} catch (e) {
    return '0';
}
return (d && d.alertmanager && d.alertmanager.reachable === true) ? '1' : '0';"""

RULE_JS = """// Read from Alertmanager through the appliance: active alerts named __RULE__.
var d = JSON.parse(value);
var am = d && d.alertmanager;
if (!am || am.reachable !== true) {
    throw 'Alertmanager state not readable through the appliance';
}
var list = am.alerts || [];
var n = 0;
for (var i = 0; i < list.length; i++) {
    var a = list[i];
    if (a && a.name === '__RULE__' && (a.state === 'active' || a.state === 'firing')) {
        n++;
    }
}
return String(n);"""

DISCOVERY_JS = """var d = JSON.parse(value);
var rows = d && d.components;
if (Object.prototype.toString.call(rows) !== '[object Array]') {
    throw 'the health answer has no component list';
}
var out = [];
for (var i = 0; i < rows.length; i++) {
    var r = rows[i];
    if (!r || !r.id) {
        continue;
    }
    out.push({'{#CID}': String(r.id), '{#CNAME}': String(r.name || r.id), '{#CGROUP}': String(r.group || 'core')});
}
return JSON.stringify(out);"""

STATUS_JS = """var OK = __OK__;
var DOWN = __DOWN__;
var OPTIONAL_GROUPS = __OPTIONAL__;
var d = JSON.parse(value);
var rows = (d && d.components) || [];
for (var i = 0; i < rows.length; i++) {
    var r = rows[i];
    if (!r || r.id !== '{#CID}') {
        continue;
    }
    var s = String(r.status || '');
    if (OK.indexOf(s) >= 0) {
        return '0';
    }
    if (DOWN.indexOf(s) >= 0) {
        return OPTIONAL_GROUPS.indexOf(String(r.group || 'core')) >= 0 ? '2' : '3';
    }
    return '1';
}
throw 'component {#CID} is not in the health answer';"""


class GenError(Exception):
    pass


def _uuid(*parts: str) -> str:
    """Stable UUIDv4-shaped id (Zabbix import wants the v4 form) derived from the names."""
    h = hashlib.sha256("\x1f".join(("amastan-w9-3",) + parts).encode("utf-8")).hexdigest()
    return h[:12] + "4" + h[13:16] + "89ab"[int(h[16], 16) % 4] + h[17:32]


def _clean(text: str) -> str:
    """Drop Prometheus template fragments ({{ $labels.x }}) from a summary."""
    out = re.sub(r"\s*[:(]?\s*\{\{.*?\}\}\s*\)?", "", text or "")
    return re.sub(r"\s+", " ", out).strip()


def load_rules(rule_dir: Path) -> list[dict]:
    files = sorted(rule_dir.glob("alert-rules*.yml"))
    if not files:
        raise GenError(f"no alert-rules*.yml under {rule_dir}")
    rules: list[dict] = []
    seen: set[str] = set()
    for path in files:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for group in doc.get("groups") or []:
            for rule in group.get("rules") or []:
                name = rule.get("alert")
                if not name:
                    continue
                if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name):
                    raise GenError(f"{path.name}: alert name {name!r} cannot be a Zabbix key parameter")
                if name in seen:
                    raise GenError(f"alert {name} defined twice")
                seen.add(name)
                sev = str((rule.get("labels") or {}).get("severity") or "")
                if sev not in SEVERITY:
                    raise GenError(f"{path.name}: {name} severity {sev!r} has no Zabbix mapping")
                rules.append(
                    {
                        "name": name,
                        "file": path.name,
                        "severity": sev,
                        "for": str(rule.get("for") or "0s"),
                        "summary": _clean(str((rule.get("annotations") or {}).get("summary") or "")) or name,
                    }
                )
    return rules


def _status_classes() -> tuple[list[str], list[str], list[str]]:
    spec = importlib.util.spec_from_file_location("amastan_check_for_gen", CHECK)
    if spec is None or spec.loader is None or not CHECK.is_file():
        raise GenError(f"missing {CHECK}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return list(mod.OK_STATUSES), list(mod.DOWN_STATUSES), list(mod.OPTIONAL_GROUPS)


def _js(*scripts: str) -> list[dict]:
    return [{"type": "JAVASCRIPT", "parameters": [s]} for s in scripts]


def _tags(**kv: str) -> list[dict]:
    return [{"tag": k, "value": v} for k, v in kv.items()]


def _http_item(key: str, name: str, path: str, description: str, triggers: list[dict]) -> dict:
    return {
        "uuid": _uuid("item", key),
        "name": name,
        "type": "HTTP_AGENT",
        "key": key,
        "delay": "{$AMASTAN_POLL_INTERVAL}",
        "history": "1h",
        "trends": "0",
        "value_type": "TEXT",
        "description": description,
        "timeout": "{$AMASTAN_TIMEOUT}",
        "url": BASE_URL + path,
        "follow_redirects": "NO",
        "headers": [
            {"name": "Authorization", "value": "Bearer {$AMASTAN_TOKEN}"},
            {"name": "Accept", "value": "application/json"},
        ],
        "status_codes": "200",
        "verify_peer": "YES",
        "verify_host": "YES",
        "tags": _tags(amastan_source="health_api" if key == HEALTH_KEY else "alertmanager"),
        "triggers": triggers,
    }


def _dependent(master: str, key: str, name: str, script: str, *, guard: bool = True, **extra) -> dict:
    item = {
        "uuid": _uuid("item", key),
        "name": name,
        "type": "DEPENDENT",
        "key": key,
        "delay": "0",
        "history": "7d",
        "trends": "0",
        "preprocessing": _js(GUARD_JS, script) if guard else _js(script),
        "master_item": {"key": master},
    }
    description = extra.pop("description", "")
    if description:
        item["description"] = description
    item.update(extra)
    return item


def _trigger(expr: str, name: str, priority: str, description: str, source: str, **extra) -> dict:
    tags = extra.pop("tags", None) or _tags(amastan_source=source)
    trig = {
        "uuid": _uuid("trigger", expr),
        "expression": expr,
        "name": name,
        "priority": priority,
        "description": description,
    }
    trig.update(extra)
    trig["tags"] = tags
    return trig


def _rule_item(rule: dict) -> dict:
    name = rule["name"]
    key = f"amastan.rule.firing[{name}]"
    expr = f"last(/{TEMPLATE}/{key})>0"
    desc = (
        f"Active alerts through the appliance's Alertmanager view (GET /admin/notifications, auditor token). "
        f"Prometheus rule {name} in monitoring/prometheus/{rule['file']} "
        f"(severity {rule['severity']}, for {rule['for']}). Counted by state only: active or firing counts, "
        f"suppressed (silenced or inhibited) does not. When Alertmanager cannot be read the "
        f"item is not supported and this trigger keeps its last state (see 'Amastan: alert state not readable')."
    )
    trig = _trigger(
        expr,
        f"Amastan: {rule['summary']} ({name})",
        SEVERITY[rule["severity"]],
        desc,
        "alertmanager",
        tags=_tags(amastan_rule=name, amastan_source="alertmanager"),
    )
    return _dependent(
        ALERTS_KEY,
        key,
        f"Rule {name}: active alerts (from Alertmanager)",
        RULE_JS.replace("__RULE__", name),
        value_type="UNSIGNED",
        description=desc,
        tags=_tags(amastan_rule=name, amastan_source="alertmanager"),
        triggers=[trig],
    )


def build_http_template(rules: list[dict], interval: int) -> dict:
    ok, down, optional = _status_classes()
    t2a_name = "Amastan: alert state not readable (the appliance did not answer the alert read)"
    t2a_expr = f"nodata(/{TEMPLATE}/{ALERTS_KEY},{{$AMASTAN_NODATA_PERIOD}})=1"
    health = _http_item(
        HEALTH_KEY,
        "Health answer (raw)",
        "/api/dashboard/system-health",
        "The console's Health page. No response cache on the appliance: each poll probes every component.",
        [
            _trigger(
                T1_EXPR,
                T1_NAME,
                "HIGH",
                "No Health answer for {$AMASTAN_NODATA_PERIOD}: the token was refused, revoked or has expired, "
                "the appliance's database (MongoDB, which holds the tokens) is down, the certificate was not "
                "verified, or the appliance is down. MongoDBDown itself cannot be read during that outage.",
                "health_api",
            )
        ],
    )
    alerts = _http_item(
        ALERTS_KEY,
        "Alert state (raw, from Alertmanager)",
        "/admin/notifications",
        "Active alerts through the appliance's Alertmanager view (Alertmanager itself has no login and is not polled directly).",
        [
            _trigger(
                t2a_expr,
                t2a_name,
                "HIGH",
                "No answer to the alert read for {$AMASTAN_NODATA_PERIOD}: the rule triggers cannot change.",
                "alertmanager",
                dependencies=[{"name": T1_NAME, "expression": T1_EXPR}],
            )
        ],
    )
    floor_key = "amastan.poll.interval"
    floor = _dependent(
        HEALTH_KEY,
        floor_key,
        "Poll interval (template setting)",
        FLOOR_REPORT_JS,
        guard=False,
        value_type="UNSIGNED",
        units="s",
        triggers=[
            _trigger(
                f"last(/{TEMPLATE}/{floor_key})<{FLOOR_SECONDS}",
                "Amastan: poll interval below the 60 s floor (nothing is computed)",
                "HIGH",
                "Set {$AMASTAN_POLL_INTERVAL} to 60s or more (default 300s). Below it every other item stops; "
                "the polls still reach the appliance until the macro is fixed.",
                "template",
            )
        ],
    )
    readable_key = "amastan.health.readable"
    readable = _dependent(
        HEALTH_KEY,
        readable_key,
        "Health answer readable",
        READABLE_JS,
        value_type="UNSIGNED",
        triggers=[
            _trigger(
                f"last(/{TEMPLATE}/{readable_key})=0",
                "Amastan: the Health answer is not readable (wrong address or port?)",
                "HIGH",
                "The management console answered without a Health component list. Check {$AMASTAN_MGMT_HOST} "
                "and {$AMASTAN_MGMT_PORT}: the management address, never the data address.",
                "health_api",
            )
        ],
    )
    stale_key = "amastan.health.stale"
    stale = _dependent(
        HEALTH_KEY,
        stale_key,
        "Health answer is a stale copy",
        STALE_JS,
        value_type="UNSIGNED",
        triggers=[
            _trigger(
                f"last(/{TEMPLATE}/{stale_key})=1",
                "Amastan: the Health answer is a stale copy (a store does not answer)",
                "WARNING",
                "Redis or MongoDB did not answer in time: the appliance served its last good copy (stale_since); "
                "the store rows are live and show which one.",
                "health_api",
            )
        ],
    )
    reach_key = "amastan.alertmanager.reachable"
    reachable = _dependent(
        ALERTS_KEY,
        reach_key,
        "Alertmanager readable by the appliance",
        REACHABLE_JS,
        value_type="UNSIGNED",
        triggers=[
            _trigger(
                f"last(/{TEMPLATE}/{reach_key})=0",
                "Amastan: alert state not readable (the appliance cannot reach Alertmanager)",
                "HIGH",
                "The rule items are not supported meanwhile and their triggers keep their last state. "
                "The Alertmanager row of the Health components shows the same outage.",
                "alertmanager",
            )
        ],
    )
    status_js = (
        STATUS_JS.replace("__OK__", _js_list(ok)).replace("__DOWN__", _js_list(down)).replace("__OPTIONAL__", _js_list(optional))
    )
    status_key = "amastan.component.status[{#CID}]"
    discovery = {
        "uuid": _uuid("discovery", "components"),
        "name": "Health components",
        "type": "DEPENDENT",
        "key": "amastan.components.discovery",
        "delay": "0",
        "description": "One item per Health row (the rows depend on the layout and the edition).",
        "preprocessing": _js(GUARD_JS, DISCOVERY_JS),
        "master_item": {"key": HEALTH_KEY},
        "item_prototypes": [
            {
                "uuid": _uuid("prototype", status_key),
                "name": "Component {#CNAME}: status",
                "type": "DEPENDENT",
                "key": status_key,
                "delay": "0",
                "history": "7d",
                "trends": "0",
                "value_type": "UNSIGNED",
                "description": "0 OK (healthy, not configured, not in this edition), 1 not verified, "
                "2 optional component down, 3 core component down. Group: {#CGROUP}.",
                "valuemap": {"name": VALUEMAP},
                "preprocessing": _js(GUARD_JS, status_js),
                "master_item": {"key": HEALTH_KEY},
                "tags": _tags(amastan_component="{#CID}", amastan_source="health_api"),
                "trigger_prototypes": [
                    _proto(status_key, 3, "Amastan: {#CNAME} is down (Health)", "HIGH"),
                    _proto(status_key, 2, "Amastan: optional {#CNAME} is down (Health)", "WARNING"),
                    _proto(status_key, 1, "Amastan: {#CNAME} is not verified (Health: unknown or starting)", "WARNING"),
                ],
            }
        ],
    }
    template = {
        "uuid": _uuid("template", TEMPLATE),
        "template": TEMPLATE,
        "name": TEMPLATE,
        "description": (
            "Amastan AI-SWG health and alerts, read with a read-only auditor API token from the management TLS console "
            "(https://<management address>:8443; it needs ADMIN_UI_SCHEME=https, and never the data :8443). One trigger per "
            "Prometheus alert rule (active alerts through the appliance's Alertmanager view, GET /admin/notifications); Health "
            "rows have their own triggers. Generated by scripts/integrations/gen_zabbix_template.py; "
            "see monitoring/integrations/zabbix/README.md."
        ),
        "groups": [{"name": GROUP}],
        "items": [health, alerts, floor, readable, stale, reachable] + [_rule_item(r) for r in rules],
        "discovery_rules": [discovery],
        "macros": [
            {"macro": "{$AMASTAN_MGMT_HOST}", "description": "Management address or name of the appliance (its console certificate must name it). Never the data address."},
            {"macro": "{$AMASTAN_MGMT_PORT}", "value": "8443", "description": "Management TLS console port."},
            {"macro": "{$AMASTAN_NODATA_PERIOD}", "value": "11m", "description": "No answer for this long raises 'health API not answering' (about two polls plus one minute)."},
            {"macro": "{$AMASTAN_POLL_INTERVAL}", "value": f"{interval}s", "description": "Poll interval, 60s or more (default 300s). Below 60s nothing is computed."},
            {"macro": "{$AMASTAN_TIMEOUT}", "value": "30s", "description": "HTTP timeout per poll."},
            {"macro": "{$AMASTAN_TOKEN}", "type": "SECRET_TEXT", "description": "Auditor API token, created by a superadmin in the console (People > Admins > API tokens; at most 365 days). Set on the host; never stored in the template."},
        ],
        "valuemaps": [
            {
                "uuid": _uuid("valuemap", VALUEMAP),
                "name": VALUEMAP,
                "mappings": [
                    {"value": "0", "newvalue": "OK"},
                    {"value": "1", "newvalue": "Not verified"},
                    {"value": "2", "newvalue": "Optional component down"},
                    {"value": "3", "newvalue": "Core component down"},
                ],
            }
        ],
    }
    return template


def _proto(key: str, value: int, name: str, priority: str) -> dict:
    return _trigger(
        f"last(/{TEMPLATE}/{key})={value}",
        name,
        priority,
        "From the console's Health page (GET /api/dashboard/system-health). Not an alert rule: the rules have their own triggers.",
        "health_api",
        tags=_tags(amastan_component="{#CID}", amastan_source="health_api"),
    )


def _js_list(values: list[str]) -> str:
    return "[" + ", ".join(f'"{v}"' for v in values) + "]"


def build_snmp_template() -> dict:
    key = TRAP_KEY
    crit = f'find(/{SNMP_TEMPLATE}/{key},#1,"regexp","{{$AMASTAN_SNMP_CRITICAL_REGEX}}")'
    desc = (
        "SNMP v2c trap from the appliance (System and Security problems). UDP: traps may be lost, and they are "
        "only ever 'open' (close the problem by hand). The HTTP template is the source of truth."
    )
    return {
        "uuid": _uuid("template", SNMP_TEMPLATE),
        "template": SNMP_TEMPLATE,
        "name": SNMP_TEMPLATE,
        "description": "Optional. Receives the appliance's SNMP traps (System > Alerts > Where they go > SNMP traps). Needs an SNMP interface on the host and snmptrapd with numeric OIDs.",
        "groups": [{"name": GROUP}],
        "items": [
            {
                "uuid": _uuid("item", key),
                "name": "SNMP trap from Amastan (may lose events)",
                "type": "SNMP_TRAP",
                "key": key,
                "delay": "0",
                "history": "7d",
                "trends": "0",
                "value_type": "LOG",
                "description": desc,
                "tags": _tags(amastan_source="snmp_trap"),
                "triggers": [
                    _trigger(f"{crit}=1", "Amastan: critical SNMP trap received", "HIGH", desc, "snmp_trap", type="MULTIPLE", manual_close="YES"),
                    _trigger(f"{crit}=0", "Amastan: SNMP trap received", "WARNING", desc, "snmp_trap", type="MULTIPLE", manual_close="YES"),
                ],
            }
        ],
        "macros": [
            {"macro": "{$AMASTAN_SNMP_CRITICAL_REGEX}", "value": '"critical"', "description": "Matches the trap's severity varbind (.2) when it is critical."},
            {"macro": "{$AMASTAN_SNMP_TRAP_REGEX}", "value": r"1\.3\.6\.1\.4\.1\.8072\.9999\.9999", "description": "Trap OID (the appliance's SNMP_TRAP_OID; default Net-SNMP placeholder arc) as a regular expression."},
        ],
    }


def build_export(version: str, rules: list[dict], interval: int) -> dict:
    groups_key = "groups" if version == "6.0" else "template_groups"
    return {
        "zabbix_export": {
            "version": version,
            groups_key: [{"uuid": _uuid("group", GROUP), "name": GROUP}],
            "templates": [build_http_template(rules, interval), build_snmp_template()],
        }
    }


class _Dumper(yaml.SafeDumper):
    pass


def _str_rep(dumper: yaml.SafeDumper, data: str):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_Dumper.add_representer(str, _str_rep)


def render(version: str, rules: list[dict], interval: int) -> str:
    header = (
        f"# Amastan AI-SWG Zabbix {version} template. GENERATED by scripts/integrations/gen_zabbix_template.py\n"
        f"# from monitoring/prometheus/alert-rules*.yml ({len(rules)} rules): do not edit by hand.\n"
        "# The API token is a secret macro set on the host; it is never in this file.\n"
    )
    body = yaml.dump(build_export(version, rules, interval), Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=4096)
    return header + body


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--rules-dir", type=Path, default=RULE_DIR)
    p.add_argument("--out-dir", type=Path, default=OUT_DIR)
    p.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help="default poll interval in seconds (60 or more)")
    p.add_argument("--check", action="store_true", help="exit 1 when the committed templates differ from the rules")
    args = p.parse_args(argv)
    if args.interval < FLOOR_SECONDS:
        print(f"refused: --interval {args.interval} is below the {FLOOR_SECONDS} s floor (the Health API probes every component per call)", file=sys.stderr)
        return 2
    try:
        rules = load_rules(args.rules_dir)
        outputs = {args.out_dir / f"amastan-template-{v}.yaml": render(v, rules, args.interval) for v in VERSIONS}
    except GenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.check:
        stale = [str(path) for path, text in outputs.items() if not path.is_file() or path.read_text(encoding="utf-8") != text]
        if stale:
            print("out of date (run scripts/integrations/gen_zabbix_template.py): " + ", ".join(stale), file=sys.stderr)
            return 1
        print(f"up to date: {len(rules)} rules, {len(outputs)} templates")
        return 0
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for path, text in outputs.items():
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path} ({len(rules)} rule triggers)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""W2-PF2: static guards for the two false warnings of the Wave 2 proof (no Docker required).

1. The "Envoy certificate folder is incomplete" warning. What a sidecar sees of the certificates
   differs by layout, and on an appliance it is the public copy only. The fix judges the
   certificate manager's report instead; it must not be "fixed" later by mounting certs/envoy
   (the proxy's leaf key) or the whole tree into a sidecar.
2. Keycloak is absent by design while single sign-on is off (W2-L). Nothing in the monitoring
   configuration may alert on it, or scrape it, without following that switch.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

COMPOSE_FILES = sorted(
    p for p in [*ROOT.glob("docker-compose*.yml"), *ROOT.glob("compose/**/*.yml")] if p.is_file()
)
APPLIANCE_OVERLAY = ROOT / "compose/community/appliance-services.yml"
_SIDECAR = re.compile(r"(?m)^  (sidecar(?:-[a-z])?):\n((?:    .*\n|[ \t]*\n)*)")
_CERT_MOUNT = re.compile(r"^\s*-\s*[\"']?(\./certs[^:\s\"']*):(/[^:\s\"']+)(?::(\w+))?")


def _sidecar_cert_mounts(path: Path) -> dict[str, list[tuple[str, str, str]]]:
    """{sidecar service: [(host source under ./certs, target, mode)]} for one compose file."""
    out: dict[str, list[tuple[str, str, str]]] = {}
    for m in _SIDECAR.finditer(path.read_text(encoding="utf-8")):
        mounts = [
            (mm.group(1).rstrip("/"), mm.group(2), mm.group(3) or "rw")
            for mm in (_CERT_MOUNT.match(line) for line in m.group(2).splitlines())
            if mm
        ]
        if mounts:
            out[m.group(1)] = mounts
    return out


def test_the_compose_files_are_found() -> None:
    names = {str(p.relative_to(ROOT)) for p in COMPOSE_FILES}
    for must in (
        "docker-compose.yml",
        "docker-compose.lab-appliance.yml",
        "docker-compose.appliance-data.yml",
        "compose/community/appliance-services.yml",
        "compose/layout/standard.yml",
        "compose/layout/lite.yml",
        "compose/archive/docker-compose.ha.yml",
        "compose/archive/docker-compose.ha-data.yml",
    ):
        assert must in names, must


def test_no_layout_gives_a_sidecar_the_proxys_certificate_folder() -> None:
    """certs/envoy holds the proxy's leaf key: no sidecar mounts it, in any compose file."""
    offenders = [
        f"{p.relative_to(ROOT)}: {svc}: {src}"
        for p in COMPOSE_FILES
        for svc, mounts in _sidecar_cert_mounts(p).items()
        for src, _target, _mode in mounts
        if src == "./certs/envoy" or src.startswith("./certs/envoy/")
    ]
    assert offenders == [], offenders


def test_no_sidecar_can_write_under_certs() -> None:
    offenders = [
        f"{p.relative_to(ROOT)}: {svc}: {src} ({mode})"
        for p in COMPOSE_FILES
        for svc, mounts in _sidecar_cert_mounts(p).items()
        for src, _target, mode in mounts
        if mode != "ro"
    ]
    assert offenders == [], offenders


def test_appliance_sidecars_see_only_the_public_copy() -> None:
    """The product overlay: ca.crt and server.crt, no key, no envoy folder (W2-K1)."""
    mounts = _sidecar_cert_mounts(APPLIANCE_OVERLAY)
    assert set(mounts) == {"sidecar-a", "sidecar-b"}, mounts
    for svc, got in mounts.items():
        assert got == [("./certs/public", "/certs", "ro")], (svc, got)


def test_stack_prepare_puts_no_key_and_no_envoy_folder_in_the_public_copy() -> None:
    lib = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    m = re.search(r"(?m)^prep_public_certs\(\) \{\n((?:.*\n)*?)^\}", lib)
    assert m, "prep_public_certs not found"
    installed = re.findall(r'install -m \d+ "\$c/([^"]+)"', m.group(1))
    # W2-PF3 round 3: the copy goes through safe-owner.py (never through a link in certs/).
    installed += re.findall(r'prep_safe copy(?:-certs)? "\$c" (\S+) public(?:/\S+)? ', m.group(1))
    # W5 sitting: the live interception CA certificate too (never its key).
    assert sorted(installed) == ["ca.crt", "server.crt", "tls-bump/ca.crt"], installed
    # W5 review P1: every copy into the sidecar's folder checks for certificates only.
    assert not re.search(r'prep_safe copy "\$c" \S+ public', m.group(1)), "plain copy into certs/public"


def test_the_warning_does_not_look_in_the_sidecars_own_certs_folder() -> None:
    """It judges the certificate manager's report: no path of its own, no Docker."""
    src = (ROOT / "sidecar/app/notifications/inbox.py").read_text(encoding="utf-8")
    m = re.search(r"(?m)^async def sync_envoy_certs_incomplete\(.*\n((?:(?:    .*)?\n)*)", src)
    assert m, "sync_envoy_certs_incomplete not found"
    body = m.group(1)
    assert "envoy_files_report" in body
    for banned in ("SWG_CERTS_DIR", "CERTS_DIR", "getenv", "Path(", "is_dir", "is_file", "docker"):
        assert banned not in body, banned


def test_the_certificate_manager_reports_the_folder_in_its_status() -> None:
    api = (ROOT / "scripts/runtime/certmgmt/http_api.py").read_text(encoding="utf-8")
    assert 'status["envoy_files"] = envoy_directory_report(ca_cert.parent)' in api
    # The read stays behind the certificate manager's token. RULING (CTO) W9-SEC1 R1: read with ast
    # (the set's layout is free), and the GET handler still refuses an unauthorized path of that set.
    tree = ast.parse(api)
    gated = [n.value for n in tree.body if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == "_TOKEN_GATED_GETS" for t in n.targets)]
    assert len(gated) == 1, "one top-level _TOKEN_GATED_GETS assignment"
    call = gated[0]
    assert isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "frozenset" \
        and len(call.args) == 1 and isinstance(call.args[0], ast.Set), ast.dump(call)
    members = {e.value for e in call.args[0].elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
    assert "/v1/certs/status" in members, members
    handlers = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_do_GET"]
    assert len(handlers) == 1, "one _do_GET handler"

    def _gate(node: ast.AST) -> bool:
        # if path in _TOKEN_GATED_GETS and not self._authorized(): return
        t = node.test if isinstance(node, ast.If) else None
        if not (isinstance(t, ast.BoolOp) and isinstance(t.op, ast.And) and len(t.values) == 2):
            return False
        member, refused = t.values
        return (isinstance(member, ast.Compare) and isinstance(member.left, ast.Name) and member.left.id == "path"
                and len(member.ops) == 1 and isinstance(member.ops[0], ast.In)
                and isinstance(member.comparators[0], ast.Name) and member.comparators[0].id == "_TOKEN_GATED_GETS"
                and isinstance(refused, ast.UnaryOp) and isinstance(refused.op, ast.Not)
                and isinstance(refused.operand, ast.Call) and isinstance(refused.operand.func, ast.Attribute)
                and refused.operand.func.attr == "_authorized"
                and len(node.body) == 1 and isinstance(node.body[0], ast.Return))

    first = handlers[0].body
    stmts = [s for s in first if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    assert len(stmts) >= 2 and _gate(stmts[1]), "_do_GET's first check after the path is the token gate on that set"


def test_keycloak_is_alerted_on_only_behind_the_sso_switch_and_never_scraped() -> None:
    """With single sign-on off there is no Keycloak container: a rule or a scrape job that names it
    must follow the switch. W6F-LABA-ALERTS (LABA-02, S43): a 3-minute Keycloak outage with single
    sign-on on raised nothing, so a rule now exists, gated on amastan_sso_enabled (the sidecar's
    copy of the switch); Keycloak itself is still never scraped."""
    import yaml

    prom = ROOT / "monitoring/prometheus"
    for p in sorted(prom.glob("prometheus*.yml")):
        text = p.read_text(encoding="utf-8").lower()
        assert "keycloak" not in text, p.relative_to(ROOT)
    keycloak_rules = []
    for p in sorted(prom.glob("alert-rules*.yml")):
        text = p.read_text(encoding="utf-8")
        assert 'component="keycloak"' not in text and "component='keycloak'" not in text, p.relative_to(ROOT)
        # The per-component health gauge is written only when someone opens Health: never alert on it.
        assert "swg_system_health_up" not in text, p.relative_to(ROOT)
        for group in (yaml.safe_load(text) or {}).get("groups") or []:
            for rule in group.get("rules") or []:
                body = f"{rule.get('alert') or rule.get('record')} {rule.get('expr')}".lower()
                if "keycloak" in body:
                    keycloak_rules.append((p.name, rule))
    assert keycloak_rules, "no rule raises an alert when Keycloak stops (LABA-02)"
    for name, rule in keycloak_rules:
        assert "amastan_sso_enabled" in str(rule["expr"]), f"{name}: {rule.get('alert')} is not gated on single sign-on"

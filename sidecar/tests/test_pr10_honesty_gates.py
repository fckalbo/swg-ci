"""PR10 — accumulated CI honesty gates (M1–M3 must-nots).

Locks (merge 65/67/69):
- Community SCAN_FAIL_MODE ≠ block
- clamd / OPA never publish host ports; Blocky API not 0.0.0.0; Pomerium DATA-scoped
- never compose dns: [blocky]
- never Headscale service
- never flip :8010 to TLS in compose
- never reintroduce labDirectProxy / ApplyPAC in agent sources
- CLI never offers configure agent proxy|pac|enroll-url
- CLI mutates require --confirm (dns/intel/ztna/packs/audit-bundle/cases)
- tray notify not shipped (separate gated agent PR)
- GET /api/v1/honesty/status available
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan
from sidecar.app import database

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"
_COMPOSE_GLOBS = (
    "docker-compose.yml",
    "docker-compose.lab-appliance.yml",
    "docker-compose.no-gpu.local.yml",
    "docker-compose.stabilization.yml",
    "docker-compose.oss.yml",
    "compose/archive/docker-compose.ha-data.yml",
)


def _compose_texts() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for rel in _COMPOSE_GLOBS:
        path = ROOT / rel
        if path.is_file():
            out.append((rel, path.read_text(encoding="utf-8")))
    return out


def _service_block(text: str, name: str) -> str | None:
    m = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    if not m:
        return None
    return "\n".join(
        ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )


def _load_cli():
    spec = importlib.util.spec_from_file_location("swg_admin_pr10", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


def test_pr10_scan_fail_mode_not_block() -> None:
    assert (config.SCAN_FAIL_MODE or "").lower() != "block"
    for name, text in _compose_texts():
        assert "SCAN_FAIL_MODE=block" not in text, name


def test_pr10_never_dns_blocky() -> None:
    for name, text in _compose_texts():
        assert not re.search(r"(?m)^\s+dns:\s*\[\s*blocky", text), name
        assert not re.search(r"(?m)^\s+dns:\s*\n\s+-\s*blocky\b", text), name


def test_pr10_sensors_not_published_wrong() -> None:
    lab = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    clam = _service_block(lab, "clamav")
    assert clam is not None and "ports:" not in clam
    opa = _service_block(lab, "opa")
    assert opa is not None and "ports:" not in opa
    blocky = _service_block(lab, "blocky")
    assert blocky is not None
    assert "0.0.0.0:4000" not in blocky
    assert "127.0.0.1:4000:4000" in blocky
    pom = _service_block(lab, "pomerium")
    assert pom is not None and "0.0.0.0" not in pom


def test_pr10_never_headscale_service() -> None:
    for name, text in _compose_texts():
        assert not re.search(r"(?m)^  headscale:\s*$", text), name


def test_pr10_never_8010_tls_flip() -> None:
    """DATA :8010 must stay plain HTTP; TLS second listener is :8443."""
    for name, text in _compose_texts():
        # Forbid patterns that bind TLS onto 8010
        assert not re.search(r"(?i)8010:.*\btls\b|\btls\b.*8010", text), f"{name} looks like :8010 TLS"
        assert "8010:443" not in text
        assert not re.search(r"(?m)^\s+- ['\"]?[^'\"]*8010[^'\"]*:8443", text)


def test_pr10_no_lab_direct_proxy_reintroduction_in_honesty_pack() -> None:
    """PR10 must not reintroduce PAC/labDirectProxy in the honesty pack itself.

    Full agent-tree rewrite is a separate gated Windows PR (frozen baseline).
    This gate only scans PR10-owned paths so stale appliance agent trees do not
    block the honesty/CI accumulation pack.
    """
    roots = [
        ROOT / "sidecar" / "app" / "honesty",
        ROOT / "sidecar" / "tests" / "test_pr10_honesty_gates.py",
        ROOT / "scripts" / "appliance" / "verify-honesty-pr10.sh",
        ROOT / "scripts" / "appliance" / "deploy-honesty-pr10.sh",
        ROOT / "admin-ui" / "src" / "features" / "honesty",
    ]
    # Live constant / call-site shapes — not mention-in-docs.
    live = re.compile(
        r'(?:labDirectProxy\s*=\s*["\']|func\s+ApplyPACForCurrentUser\b|ApplyPACForCurrentUser\s*\()'
    )
    hits: list[str] = []
    for root in roots:
        paths = [root] if root.is_file() else list(root.rglob("*")) if root.is_dir() else []
        for path in paths:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if live.search(text):
                hits.append(str(path))
    assert not hits, f"PAC/labDirectProxy reintroduced in PR10 pack: {hits}"


def test_pr10_cli_never_configure_agent_proxy_pac() -> None:
    mod = _load_cli()
    parser = mod.build_parser()
    help_cfg = subprocess.run(
        [sys.executable, str(CLI), "configure", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_cfg.returncode == 0
    assert "agent" not in help_cfg.stdout.split()
    # Subparser 'agent' must not exist
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "agent", "proxy", "direct"])
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "agent", "pac"])
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "agent", "enroll-url", "http://x"])


def test_pr10_cli_mutates_require_confirm() -> None:
    mod = _load_cli()
    parser = mod.build_parser()
    cases = [
        (["configure", "dns", "block", "x.invalid"], "cmd_configure_dns"),
        (["configure", "intel", "refresh"], "cmd_configure_intel"),
        (["configure", "ztna", "seed-demo"], "cmd_configure_ztna"),
        (["configure", "cases", "seed"], "cmd_configure_cases"),
        (["configure", "packs", "import-demo"], "cmd_configure_packs"),
        (["configure", "audit-bundle", "create"], "cmd_configure_audit_bundle"),
    ]
    for argv, fn_name in cases:
        args = parser.parse_args(argv)
        assert getattr(args, "confirm", False) is False
        fn = getattr(mod, fn_name)
        with pytest.raises(ValueError, match="--confirm"):
            fn(args)


def test_pr10_tray_notify_not_shipped_in_honesty_api(
    monkeypatch: pytest.MonkeyPatch, jwt_key_paths
) -> None:
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    try:
        with TestClient(app_main.app) as client:
            r = client.get("/api/v1/honesty/status")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["tray_notify"]["shipped"] is False
            assert body["pack"] == "pr10"
            assert "Fully secure" not in (body.get("honesty") or "")
            assert "Protected" not in (body.get("honesty") or "")
            ids = {x["id"] for x in body["locks"]}
            assert "ready_independent_of_sensors" in ids
            assert "windows_frozen_baseline" in ids
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def test_pr10_ready_handler_source_ignores_sensors() -> None:
    """Static gate: /ready implementation must not call clamav/blocky/opa/pomerium."""
    main_py = (ROOT / "sidecar" / "app" / "main.py").read_text(encoding="utf-8")
    # ready() is typically the last route handler — match through EOF.
    m = re.search(r"(?ms)^async def ready\(\):(.*)\Z", main_py)
    assert m, "ready() missing"
    body = m.group(1).lower()
    for bad in ("clamav", "blocky", "pomerium", "ping_opa", "opa_url", "clamd"):
        assert bad not in body, f"/ready must not reference {bad}"


def test_pr10_cli_show_honesty() -> None:
    mod = _load_cli()
    parser = mod.build_parser()
    a = parser.parse_args(["show", "honesty"])
    assert a.show_cmd == "honesty"
    help_show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert "honesty" in help_show.stdout


@pytest.mark.parametrize("strict", [True, False])
def test_pr10_8010_lock_detail_follows_pilot_http_strict(monkeypatch: pytest.MonkeyPatch, strict: bool) -> None:
    """W1-E / Q5: the :8010 statement is true for the running PILOT_HTTP_STRICT and never says TLS-only."""
    from sidecar.app.honesty import routes as honesty_routes

    monkeypatch.setattr(config, "PILOT_HTTP_STRICT", strict)
    lock = next(x for x in honesty_routes._locks() if x["id"] == "no_8010_tls_claim")
    detail = lock["detail"]
    assert "HTTPS DATA :8443" in detail
    assert ":8010" in detail
    assert "only" not in detail.split(":8010")[0]  # nothing before :8010 claims ":8443 only"
    assert "TLS-only" not in detail and ":8443 only" not in detail
    if strict:
        assert "/health and a bootstrap answer only" in detail
        assert "the default" in detail
    else:
        assert "off" in detail and "bootstrap answer only" not in detail


def test_pr10_8010_lock_detail_names_valve_devices(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fix round 2 (P3-2): with strict on and a valve list, the text must not say bootstrap-only for every PC."""
    from sidecar.app.honesty import routes as honesty_routes

    monkeypatch.setattr(config, "PILOT_HTTP_STRICT", True)
    monkeypatch.setattr(config, "PILOT_HTTP_VALVE_DEVICES", frozenset({"dev-1", "dev-2"}))
    detail = next(x for x in honesty_routes._locks() if x["id"] == "no_8010_tls_claim")["detail"]
    assert "2 device(s) on PILOT_HTTP_VALVE_DEVICES" in detail
    assert "full device API on :8010" in detail
    assert "/health" in detail
    assert "does not yet verify" in detail
    monkeypatch.setattr(config, "PILOT_HTTP_VALVE_DEVICES", frozenset())
    detail = next(x for x in honesty_routes._locks() if x["id"] == "no_8010_tls_claim")["detail"]
    assert "PILOT_HTTP_VALVE_DEVICES" not in detail
    assert "/health" in detail

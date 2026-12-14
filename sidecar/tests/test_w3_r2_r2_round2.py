"""W3-R2 round 2: seccomp host-path fail-closed, honesty flag, proxy IP normalisation, Activity via."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GOBLIN = ROOT / "third_party" / "goblin"
COMPOSE_OVERLAY = ROOT / "compose" / "modules" / "goblin.yml"
DOCKER_RUNNER = GOBLIN / "control" / "docker_runner.py"
SECCOMP = GOBLIN / "deploy" / "appliance" / "seccomp" / "neko-session.json"

sys.path.insert(0, str(GOBLIN))


def test_f019_seccomp_uses_host_path_when_present(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Session start must pass dockerd the seccomp profile JSON content (not a host path string)."""
    from control import docker_runner as dr  # type: ignore

    profile = tmp_path / "neko-session.json"
    body = json.dumps(
        {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW"}]}
    )
    profile.write_text(body, encoding="utf-8")
    # Tests inject the host path; product default is /opt/amastan/.../neko-session.json.
    # Docker Engine API needs the profile JSON content (path form → invalid character '/').
    monkeypatch.setattr(dr, "_SECCOMP_HOST_PATH_FOR_TEST", profile)
    opt = dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=True)
    assert any(str(s) == f"seccomp={body}" for s in opt), opt
    assert not any(str(s) == f"seccomp={profile}" for s in opt), opt
    # Compose overlay must bind the shipped profile so the runner can read it into content.
    overlay = COMPOSE_OVERLAY.read_text(encoding="utf-8")
    assert "neko-session.json" in overlay or "seccomp" in overlay.lower()
    assert "/opt/amastan/third_party/goblin/deploy/appliance/seccomp" in overlay or "GOBLIN_NEKO_SECCOMP" in overlay


def test_f019_seccomp_missing_refuses_session_in_appliance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Appliance mode must refuse to start a session when the host seccomp profile is absent."""
    from control import docker_runner as dr  # type: ignore

    missing = tmp_path / "absent" / "neko-session.json"
    monkeypatch.setattr(dr, "_SECCOMP_HOST_PATH_FOR_TEST", missing)
    with pytest.raises(RuntimeError, match="seccomp"):
        dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=True)
    # Non-appliance must not silently claim a profile either when path is forced-missing:
    # still no seccomp= entry (dev), but appliance is the fail-closed path under test.
    opt = dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=False)
    assert not any(str(s).startswith("seccomp=") for s in opt)


@pytest.mark.asyncio
async def test_filtered_defaults_false_until_proven(monkeypatch: pytest.MonkeyPatch) -> None:
    """Product honesty: filtered=False until the Wave 3 proof-VM flag is set (defaults off)."""
    from sidecar.app import config
    from sidecar.app import admin_rbi
    from sidecar.app.rbi import engine as rbi_engine

    monkeypatch.setattr(config, "RBI_GATEWAY_POLICY_PROVEN", False)
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: None)
    out = await rbi_engine.overview()
    assert out.get("filtered") is False
    # admin capacity must use the same proven gate (not a hard-coded True).
    src = Path(admin_rbi.__file__).read_text(encoding="utf-8")
    assert "RBI_GATEWAY_POLICY_PROVEN" in src
    assert getattr(config, "RBI_GATEWAY_POLICY_PROVEN") is False


@pytest.mark.asyncio
async def test_filtered_true_only_when_proven_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """When RBI_GATEWAY_POLICY_PROVEN is on, overview may claim filtered=True."""
    from sidecar.app import config
    from sidecar.app.rbi import engine as rbi_engine

    monkeypatch.setattr(config, "RBI_GATEWAY_POLICY_PROVEN", True)
    monkeypatch.setattr(rbi_engine, "hop_client", lambda: None)
    out = await rbi_engine.overview()
    assert out.get("filtered") is True


def test_proxy_bare_ip_normalises_for_firefox_and_firewall() -> None:
    """Bare SWG_DATA_IP → iptables uses IP only; Firefox policy gets ip:80."""
    from control.firewall import session_firewall_rules  # type: ignore
    from control.start_url import merge_gateway_proxy_policy, normalize_data_proxy  # type: ignore

    bare = "10.0.0.79"  # as compose sets from SWG_DATA_IP
    ip, firefox = normalize_data_proxy(bare)
    assert ip == "10.0.0.79"
    assert firefox == "10.0.0.79:80"

    pol = merge_gateway_proxy_policy({"policies": {}}, data_proxy=bare)
    proxy = pol["policies"]["Proxy"]
    assert proxy["HTTPProxy"] == "10.0.0.79:80"
    assert proxy["SSLProxy"] == "10.0.0.79:80"

    rules = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.0.79",
        turn_enabled=False,
        proxy_ip="172.30.0.2",
        data_proxy_ip=bare,  # bare IP from env
    )
    flat = [" ".join(r) for r in rules]
    assert any(
        "--ctorigdst" in r
        and r[r.index("--ctorigdst") + 1] == "10.0.0.79"
        and "--ctorigdstport" in r
        and r[r.index("--ctorigdstport") + 1] == "80"
        and "-p" in r
        and r[r.index("-p") + 1] == "tcp"
        and "-j" in r
        and r[r.index("-j") + 1] == "ACCEPT"
        for r in rules
    )
    # Must not place host:port into -d for iptables.
    assert not any("-d 10.0.0.79:80" in r for r in flat)


@pytest.mark.asyncio
async def test_session_block_activity_tagged_via_rbi_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ordinary allow/block from a session IP must carry via=rbi_session on Activity."""
    from datetime import datetime, timedelta, timezone
    from typing import Any

    from sidecar.app import database as database_mod
    from sidecar.app import rbi_service
    from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore

    rows: list[dict[str, Any]] = []

    async def _log(**kwargs):
        rows.append(kwargs)

    monkeypatch.setattr(rbi_service, "write_rbi_session_activity", _log, raising=False)
    store = FakeRbiMongoStore()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    now = datetime.now(timezone.utc)
    await store.update_one(
        {"rbi_session_id": "gbl_bbbbbbbbbbbbbbbb"},
        {
            "$set": {
                "rbi_session_id": "gbl_bbbbbbbbbbbbbbbb",
                "status": "active",
                "session_ip": "172.30.0.94",
                "requester_user_id": "dave",
                "tenant_id": "global",
                "expires_at": now + timedelta(minutes=20),
            }
        },
        upsert=True,
    )
    # Block stays block, but Activity must still be tagged.
    decision = await rbi_service.apply_session_no_loop(
        verdict="block",
        client_ip="172.30.0.94",
        tenant_id="global",
        url="https://blocked.example/",
    )
    assert decision.get("via") == "rbi_session"
    assert decision.get("verdict") == "block"
    await rbi_service.record_session_traffic_activity(
        client_ip="172.30.0.94",
        tenant_id="global",
        url="https://blocked.example/",
        verdict="block",
        decided_by="block_list",
    )
    assert rows, "expected Activity row for in-session block"
    assert rows[0].get("via") == "rbi_session"
    assert rows[0].get("user_id") == "dave"

    # Policy helper must inject via into classify Activity kwargs for session peers.
    from sidecar.app.policy import service as policy_service

    assert hasattr(policy_service, "inject_rbi_session_via_flags") or hasattr(
        policy_service, "_ViaRbiSessionTasks"
    )
    inject = getattr(policy_service, "inject_rbi_session_via_flags", None)
    if inject is not None:
        kwargs = inject({"url": "https://x.test/", "verdict": "allow", "client_ip": "172.30.0.94"})
        assert "via=rbi_session" in str(kwargs.get("response_flags") or "")

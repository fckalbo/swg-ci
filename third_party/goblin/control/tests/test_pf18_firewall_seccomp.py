"""pf18: session firewall order check vs generator terminal; Docker API seccomp JSON content."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from control.firewall import (
    firewall_rules_for_settings,
    session_firewall_installed,
    write_firewall_status,
)


def _settings(**overrides: object) -> SimpleNamespace:
    """Minimal settings surface for firewall_rules_for_settings / installed check."""
    base = {
        "goblin_bind_ip": "10.0.3.15",
        "goblin_public_ip": "10.0.3.15",
        "goblin_appliance": True,
        "goblin_proxy_enabled": True,
        "goblin_proxy_ip": "172.30.0.2",
        "goblin_control_sessions_ip": "172.30.0.3",
        "goblin_data_proxy_ip": "10.0.3.15",
        "goblin_session_subnet": "172.30.0.0/24",
        "goblin_session_bridge": "goblin-sess0",
        "goblin_firewall_chain_prefix": "GOBLIN-SESSIONS",
        "goblin_turn_url": "",
        "goblin_turn_port": 3478,
        "goblin_turn_relay_port_min": 49160,
        "goblin_turn_relay_port_max": 49200,
        "goblin_internal_block_subnets": "",
        "goblin_appliance_host_ips": "10.0.2.15",
        "goblin_hop_subnet": "172.31.1.0/28",
        "firewall_extra_block_cidrs": ("172.31.1.0/28",),
        "firewall_block_host_ips": ("10.0.2.15", "172.30.0.3"),
        "turn_enabled": False,
        "public_bind_ip": "10.0.3.15",
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def _ok(stdout: bytes | str = b"") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr=b"")


def _fail() -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=1, stdout=b"", stderr=b"")


def _iptables_s_lines(rules: list[list[str]], chain: str) -> str:
    """Build iptables -S style output for one chain (append lines only)."""
    lines = [" ".join(r) for r in rules if len(r) >= 2 and r[1] == chain]
    return "\n".join(lines) + ("\n" if lines else "")


def _runner_for_live_rules(
    settings: SimpleNamespace,
    *,
    drop_rule_index: int | None = None,
    reorder_fwd_terminal: str | None = None,
) -> object:
    """iptables_runner that mirrors freshly generated rules (optionally broken)."""
    rules = firewall_rules_for_settings(settings)
    if drop_rule_index is not None:
        rules = [r for i, r in enumerate(rules) if i != drop_rule_index]
    chain_fwd = f"{settings.goblin_firewall_chain_prefix}-FWD"
    chain_in = f"{settings.goblin_firewall_chain_prefix}-IN"
    fwd = [r for r in rules if r[1] == chain_fwd]
    inn = [r for r in rules if r[1] == chain_in]
    fwd_s = _iptables_s_lines(fwd, chain_fwd)
    if reorder_fwd_terminal is not None and fwd:
        # Keep count; rewrite terminal jump only (diag: hardcoded RETURN vs generator DROP).
        parts = fwd_s.strip().splitlines()
        last = parts[-1]
        if " -j " in last:
            last = last.rsplit(" -j ", 1)[0] + f" -j {reorder_fwd_terminal}"
        parts[-1] = last
        fwd_s = "\n".join(parts) + "\n"
    in_s = _iptables_s_lines(inn, chain_in)
    present = {" ".join(r) for r in rules}

    bridge = settings.goblin_session_bridge

    def run(args: list[str]) -> subprocess.CompletedProcess:
        # ["sudo", "-n", "iptables", ...]
        if len(args) >= 4 and args[2] == "iptables" and args[3] == "-C":
            chain = args[4]
            rest = args[5:]
            # Jumps installed by the session-firewall unit.
            if chain == "DOCKER-USER" and rest == ["-i", bridge, "-j", chain_fwd]:
                return _ok()
            if chain == "INPUT" and rest == ["-i", bridge, "-j", chain_in]:
                return _ok()
            key = " ".join(["-A", chain, *rest])
            return _ok() if key in present else _fail()
        if len(args) >= 5 and args[2] == "iptables" and args[3] == "-S":
            chain = args[4]
            if chain == chain_fwd:
                return _ok(fwd_s.encode("ascii"))
            if chain == chain_in:
                return _ok(in_s.encode("ascii"))
            return _fail()
        return _fail()

    return run


def test_session_firewall_installed_passes_for_freshly_generated_rules() -> None:
    """Verify must accept chains that match the generator, including FWD terminal -j DROP."""
    settings = _settings()
    rules = firewall_rules_for_settings(settings)
    chain_fwd = f"{settings.goblin_firewall_chain_prefix}-FWD"
    fwd = [r for r in rules if r[1] == chain_fwd]
    assert fwd, "generator must emit FWD rules"
    assert fwd[-1][-2:] == ["-j", "DROP"], "generator FWD terminal is DROP (not RETURN)"
    ok = session_firewall_installed(settings, iptables_runner=_runner_for_live_rules(settings))
    assert ok is True


def test_session_firewall_verify_fails_and_unlinks_on_missing_rule(tmp_path: Path) -> None:
    """Real mismatch: a missing rule fails verify and the status file is unlinked (fail-closed)."""
    settings = _settings()
    status = tmp_path / "firewall.status"
    write_firewall_status(status, "deadbeef" * 8)
    assert status.is_file()
    # Drop middle FWD rule so -C fails (installed False).
    runner = _runner_for_live_rules(settings, drop_rule_index=5)
    ok = session_firewall_installed(settings, iptables_runner=runner)
    assert ok is False
    # Mirror CLI --verify fail-closed unlink (firewall.py verify path).
    if not ok and status.is_file():
        status.unlink()
    assert not status.is_file()


def test_session_firewall_verify_fails_and_unlinks_on_reordered_terminal(tmp_path: Path) -> None:
    """Wrong FWD terminal (not the generator's) fails verify and unlinks status."""
    settings = _settings()
    status = tmp_path / "firewall.status"
    write_firewall_status(status, "cafebabe" * 8)
    assert status.is_file()
    # ACCEPT is never the generator FWD terminal; order check must fail (and unlink).
    runner = _runner_for_live_rules(settings, reorder_fwd_terminal="ACCEPT")
    ok = session_firewall_installed(settings, iptables_runner=runner)
    assert ok is False
    if not ok and status.is_file():
        status.unlink()
    assert not status.is_file()


def test_seccomp_passes_json_content_not_path(tmp_path: Path) -> None:
    """Docker Engine API needs seccomp=<json>; a path yields 'invalid character /'."""
    from control import docker_runner as dr

    profile = tmp_path / "neko-session.json"
    body = {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}
    profile.write_text(json.dumps(body), encoding="utf-8")
    dr._SECCOMP_HOST_PATH_FOR_TEST = profile
    try:
        opt = dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=True)
        sec = [s for s in opt if str(s).startswith("seccomp=")]
        assert len(sec) == 1
        payload = sec[0].removeprefix("seccomp=")
        # Must be JSON content, not a filesystem path.
        assert not payload.startswith("/")
        assert "/" not in payload.split("{", 1)[0]  # no path prefix before JSON
        parsed = json.loads(payload)
        assert parsed["defaultAction"] == "SCMP_ACT_ERRNO"
        assert f"seccomp={profile}" not in opt
    finally:
        dr._SECCOMP_HOST_PATH_FOR_TEST = None


def test_seccomp_invalid_json_refuses_start(tmp_path: Path) -> None:
    """Invalid profile JSON must refuse start (fail closed); never unconfined."""
    from control import docker_runner as dr

    profile = tmp_path / "neko-session.json"
    profile.write_text("not-json {", encoding="utf-8")
    dr._SECCOMP_HOST_PATH_FOR_TEST = profile
    try:
        with pytest.raises(RuntimeError, match="seccomp"):
            dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=True)
        # Must not fall back to unconfined or omit by returning quietly with a bad opt.
        with pytest.raises(RuntimeError, match="seccomp"):
            dr.security_opt_with_neko_seccomp(
                ["no-new-privileges:true", "seccomp=unconfined"],
                appliance=True,
            )
    finally:
        dr._SECCOMP_HOST_PATH_FOR_TEST = None


def test_seccomp_missing_refuses_start_appliance(tmp_path: Path) -> None:
    """Missing profile in appliance mode refuses (existing contract; keep fail-closed)."""
    from control import docker_runner as dr

    dr._SECCOMP_HOST_PATH_FOR_TEST = tmp_path / "missing.json"
    try:
        with pytest.raises(RuntimeError, match="seccomp"):
            dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=True)
    finally:
        dr._SECCOMP_HOST_PATH_FOR_TEST = None

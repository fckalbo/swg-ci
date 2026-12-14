"""W3 pf26: session FWD must accept the locked data proxy by original destination.

DIAG 12: Docker DNATs data_ip:80/443 to the HAProxy container on 172.16.0.0/12.
Matching -d <data_ip> never sees the post-DNAT packet; --ctorigdst/--ctorigdstport
does (same pattern as TURN). Accept must sit before block_host / extra_block /
_BLOCKED_DST drops. Never accept by container or docker-bridge destination.
"""

from __future__ import annotations

from control.firewall import session_firewall_rules


def _data_proxy_accepts(rules: list[list[str]]) -> list[list[str]]:
    """ACCEPT rules that name the locked data proxy (any match style)."""
    out: list[list[str]] = []
    for r in rules:
        if "-j" not in r or r[r.index("-j") + 1] != "ACCEPT":
            continue
        joined = " ".join(r)
        if "10.0.3.15" in joined and ("80" in joined or "443" in joined):
            out.append(r)
    return out


def test_data_proxy_accept_uses_ctorigdst_and_ctorigdstport() -> None:
    rules = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.3.15",
        turn_enabled=False,
        data_proxy_ip="10.0.3.15",
    )
    accepts = _data_proxy_accepts(rules)
    assert len(accepts) == 2, f"expected ACCEPT for 80 and 443, got {accepts!r}"

    for dport in ("80", "443"):
        match = [
            r
            for r in accepts
            if r
            == [
                "-A",
                "GOBLIN-SESSIONS-FWD",
                "-i",
                "goblin-sess0",
                "-s",
                "172.30.0.0/24",
                "-m",
                "conntrack",
                "--ctorigdst",
                "10.0.3.15",
                "--ctorigdstport",
                dport,
                "-p",
                "tcp",
                "-j",
                "ACCEPT",
            ]
        ]
        assert match, f"missing ctorigdst/ctorigdstport ACCEPT for port {dport}: {accepts!r}"


def test_data_proxy_accept_before_every_drop() -> None:
    rules = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.3.15",
        turn_enabled=False,
        data_proxy_ip="10.0.3.15",
        block_host_ips=("10.0.2.15",),
        extra_block_cidrs=("172.31.1.0/28",),
    )
    fwd = [r for r in rules if len(r) >= 2 and r[1] == "GOBLIN-SESSIONS-FWD"]
    accept_idxs = [
        i
        for i, r in enumerate(fwd)
        if "-j" in r
        and r[r.index("-j") + 1] == "ACCEPT"
        and "--ctorigdst" in r
        and "--ctorigdstport" in r
        and "10.0.3.15" in r
    ]
    drop_idxs = [i for i, r in enumerate(fwd) if "-j" in r and r[r.index("-j") + 1] == "DROP"]
    assert accept_idxs, "expected data-proxy ctorigdst ACCEPT rules"
    assert drop_idxs, "expected DROP rules"
    assert max(accept_idxs) < min(drop_idxs), (
        f"data-proxy ACCEPT must precede every DROP "
        f"(accepts={accept_idxs}, drops={drop_idxs})"
    )


def test_no_accept_by_docker_bridge_destination() -> None:
    rules = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.3.15",
        turn_enabled=False,
        data_proxy_ip="10.0.3.15",
    )
    for r in rules:
        if "-j" not in r or r[r.index("-j") + 1] != "ACCEPT":
            continue
        # Never ACCEPT by current -d into docker bridge / private container space.
        if "-d" in r:
            dest = r[r.index("-d") + 1]
            assert not dest.startswith("172.1"), (
                f"ACCEPT must not target docker-bridge destination: {r!r}"
            )
            assert dest != "172.16.0.0/12", f"ACCEPT must not use docker CIDR: {r!r}"


def test_empty_data_proxy_emits_no_accept() -> None:
    rules = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.3.15",
        turn_enabled=False,
        data_proxy_ip="",
    )
    flat = [" ".join(r) for r in rules]
    assert not any("--ctorigdst" in r and "ACCEPT" in r for r in flat)
    # No legacy -d data-proxy ACCEPT either when address empty.
    assert not any(
        "-d 10.0.3.15" in r and "--dport" in r and "ACCEPT" in r for r in flat
    )
    rules_none = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.3.15",
        turn_enabled=False,
        data_proxy_ip=None,
    )
    assert rules_none == rules

"""Session egress firewall rules (iptables). Single source of truth for g0-session-firewall.sh."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import subprocess
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .settings import Settings

# Private and special ranges session browsers must not reach (except via conntrack ESTABLISHED).
_BLOCKED_DST = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

def firewall_chain_names(prefix: str = "GOBLIN-SESSIONS") -> tuple[str, str]:
    p = (prefix or "GOBLIN-SESSIONS").strip()
    if not p:
        p = "GOBLIN-SESSIONS"
    return f"{p}-FWD", f"{p}-IN"


CHAIN_FWD, CHAIN_IN = firewall_chain_names("GOBLIN-SESSIONS")


def subnet_to_turn_peer_range(subnet: str) -> str:
    """Coturn 4.6 --allowed-peer-ip wants IP-IP, not CIDR."""
    net = ipaddress.ip_network(subnet.strip(), strict=False)
    return f"{net.network_address}-{net.broadcast_address}"


def session_firewall_rules(
    subnet: str,
    bridge: str,
    bind_ip: str,
    *,
    turn_enabled: bool,
    proxy_ip: str | None = None,
    control_sessions_ip: str | None = None,
    data_proxy_ip: str | None = None,
    extra_block_cidrs: tuple[str, ...] = (),
    block_host_ips: tuple[str, ...] = (),
    chain_prefix: str = "GOBLIN-SESSIONS",
    turn_port: int = 3478,
    turn_relay_min: int = 49160,
    turn_relay_max: int = 49200,
) -> list[list[str]]:
    """
    Return iptables argument lists (in order) for GOBLIN-SESSIONS-FWD and GOBLIN-SESSIONS-IN.

    FWD (DOCKER-USER -i bridge): ESTABLISHED, viewer/TURN, SWG data proxy :80/:443 via
    conntrack --ctorigdst/--ctorigdstport (survives Docker DNAT), drop private ranges,
    then DROP the rest (no direct internet).
    IN (INPUT -i bridge): ESTABLISHED/RELATED then drop the rest — nothing sessions need lives on the VM.
    Docker embedded DNS (127.0.0.11 in the container) is handled by dockerd, not on this INPUT path.
    """
    sub = subnet.strip()
    br = bridge.strip()
    host = bind_ip.strip()
    chain_fwd, chain_in = firewall_chain_names(chain_prefix)
    rules: list[list[str]] = []

    rules.append(
        [
            "-A",
            chain_fwd,
            "-i",
            br,
            "-s",
            sub,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]
    )
    proxy = (proxy_ip or "").strip()
    if proxy:
        # Proxy and sessions share one bridge with ICC disabled; Docker's own DROP in DOCKER-USER
        # still evaluates after this chain. ACCEPT must sit before the private-range DROP rules.
        rules.append(
            [
                "-A",
                chain_fwd,
                "-i",
                br,
                "-s",
                proxy,
                "-d",
                sub,
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "ACCEPT",
            ]
        )
        rules.append(
            [
                "-A",
                chain_fwd,
                "-i",
                br,
                "-s",
                sub,
                "-d",
                proxy,
                "-m",
                "conntrack",
                "--ctstate",
                "NEW",
                "-j",
                "DROP",
            ]
        )
    ctrl = (control_sessions_ip or "").strip()
    if ctrl:
        rules.append(
            [
                "-A",
                chain_fwd,
                "-i",
                br,
                "-s",
                ctrl,
                "-d",
                sub,
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "ACCEPT",
            ]
        )
    # W3-R2 F-018 / W3 pf26: sessions may reach only the SWG data address on 80/443
    # (locked Firefox proxy). Docker DNATs published data_ip:80/443 to the HAProxy
    # container on 172.16.0.0/12, so match ORIGINAL destination+port via conntrack
    # (same idea as TURN below). --ctorigdstport is the published port Firefox dials;
    # post-DNAT --dport may be the container listen port when those differ.
    data = (data_proxy_ip or "").strip()
    if data:
        # iptables needs a bare IP (strip :port if compose/env ever passes host:port).
        try:
            from .start_url import normalize_data_proxy

            data, _firefox = normalize_data_proxy(data)
        except ValueError:
            data = data.split(":", 1)[0] if data.count(":") == 1 else data
        for dport in ("80", "443"):
            rules.append(
                [
                    "-A",
                    chain_fwd,
                    "-i",
                    br,
                    "-s",
                    sub,
                    "-m",
                    "conntrack",
                    "--ctorigdst",
                    data,
                    "--ctorigdstport",
                    dport,
                    "-p",
                    "tcp",
                    "-j",
                    "ACCEPT",
                ]
            )
    for dest in block_host_ips:
        ip = (dest or "").strip()
        if not ip:
            continue
        rules.append(
            [
                "-A",
                chain_fwd,
                "-i",
                br,
                "-s",
                sub,
                "-d",
                ip,
                "-j",
                "DROP",
            ]
        )
    for cidr in extra_block_cidrs:
        c = (cidr or "").strip()
        if not c:
            continue
        rules.append(
            [
                "-A",
                chain_fwd,
                "-i",
                br,
                "-s",
                sub,
                "-d",
                c,
                "-j",
                "DROP",
            ]
        )
    if turn_enabled:
        tp = int(turn_port)
        relay = f"{int(turn_relay_min)}:{int(turn_relay_max)}"
        for proto, dport in (("tcp", str(tp)), ("udp", str(tp)), ("udp", relay)):
            rules.append(
                [
                    "-A",
                    chain_fwd,
                    "-i",
                    br,
                    "-s",
                    sub,
                    "-m",
                    "conntrack",
                    "--ctorigdst",
                    host,
                    "-p",
                    proto,
                    "--dport",
                    dport,
                    "-j",
                    "ACCEPT",
                ]
            )
    for dest in _BLOCKED_DST:
        rules.append(
            [
                "-A",
                chain_fwd,
                "-i",
                br,
                "-s",
                sub,
                "-d",
                dest,
                "-j",
                "DROP",
            ]
        )
    # W3-R2 F-018/F-046: drop everything else (no direct internet, no session-to-session).
    rules.append(
        [
            "-A",
            chain_fwd,
            "-i",
            br,
            "-s",
            sub,
            "-j",
            "DROP",
        ]
    )

    rules.append(
        [
            "-A",
            chain_in,
            "-i",
            br,
            "-s",
            sub,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]
    )
    rules.append(
        [
            "-A",
            chain_in,
            "-i",
            br,
            "-s",
            sub,
            "-j",
            "DROP",
        ]
    )
    return rules


def chain_names(prefix: str = "GOBLIN-SESSIONS") -> tuple[str, str]:
    return firewall_chain_names(prefix)


def _run_iptables(
    args: list[str],
    runner: Callable[[list[str]], subprocess.CompletedProcess],
) -> subprocess.CompletedProcess | None:
    try:
        return runner(args)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _iptables_check_rule(
    rule: list[str],
    runner: Callable[[list[str]], subprocess.CompletedProcess],
) -> bool:
    """Check one append rule via iptables -C (order-independent)."""
    if rule[0] != "-A" or len(rule) < 2:
        return False
    chain = rule[1]
    proc = _run_iptables(["sudo", "-n", "iptables", "-C", chain, *rule[2:]], runner)
    return proc is not None and proc.returncode == 0


def _iptables_check_jump(
    base_chain: str,
    jump_args: list[str],
    target: str,
    runner: Callable[[list[str]], subprocess.CompletedProcess],
) -> bool:
    proc = _run_iptables(
        ["sudo", "-n", "iptables", "-C", base_chain, *jump_args, "-j", target],
        runner,
    )
    return proc is not None and proc.returncode == 0


def _chain_order_ok(
    chain: str,
    expected_appends: int,
    terminal_suffix: str,
    runner: Callable[[list[str]], subprocess.CompletedProcess],
) -> bool:
    """
    Cheap order sanity: g0-session-firewall.sh flushes then appends in generator order,
    so matching append count plus the expected terminal -j is enough (iptables -C does not
    enforce order).
    """
    if not terminal_suffix:
        # Cannot verify without a generator terminal — fail closed.
        return False
    proc = _run_iptables(["sudo", "-n", "iptables", "-S", chain], runner)
    if proc is None or proc.returncode != 0:
        return False
    raw_out = proc.stdout or b""
    text = raw_out if isinstance(raw_out, str) else raw_out.decode("ascii", errors="replace")
    append_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("-A ")]
    if len(append_lines) != expected_appends:
        return False
    return append_lines[-1].endswith(terminal_suffix)


def _generator_terminal_suffix(chain_rules: list[list[str]]) -> str:
    """Terminal ``-j TARGET`` from the generator's last append for this chain (single source of truth)."""
    if not chain_rules:
        return ""
    last = chain_rules[-1]
    if len(last) < 2 or last[-2] != "-j":
        return ""
    return f"-j {last[-1]}"


def session_firewall_installed(
    settings: Settings,
    *,
    iptables_runner: Callable[[list[str]], subprocess.CompletedProcess] | None = None,
) -> bool:
    """True when every generated rule passes iptables -C and jumps/order checks pass."""
    run = iptables_runner or (
        lambda args: subprocess.run(args, capture_output=True, timeout=5, check=False)
    )
    bridge = settings.goblin_session_bridge
    chain_fwd, chain_in = firewall_chain_names(settings.goblin_firewall_chain_prefix)
    rules = firewall_rules_for_settings(settings)
    fwd_rules = [r for r in rules if r[1] == chain_fwd]
    in_rules = [r for r in rules if r[1] == chain_in]

    for rule in rules:
        if not _iptables_check_rule(rule, run):
            return False

    if not _iptables_check_jump("DOCKER-USER", ["-i", bridge], chain_fwd, run):
        return False
    if not _iptables_check_jump("INPUT", ["-i", bridge], chain_in, run):
        return False

    # Terminal must match the generator (FWD ends -j DROP; do not hardcode -j RETURN).
    if not _chain_order_ok(chain_fwd, len(fwd_rules), _generator_terminal_suffix(fwd_rules), run):
        return False
    if not _chain_order_ok(chain_in, len(in_rules), _generator_terminal_suffix(in_rules), run):
        return False
    return True


class SessionFirewallCache:
    """Cache positive firewall checks for 15s; never cache False."""

    def __init__(self, probe: Callable[[], bool]) -> None:
        self._probe = probe
        self._lock = threading.Lock()
        self._true_until: float = 0.0

    def check(self, *, fresh: bool = False) -> bool:
        if not fresh:
            with self._lock:
                if time.monotonic() < self._true_until:
                    return True
        ok = self._probe()
        with self._lock:
            if ok:
                self._true_until = time.monotonic() + 15.0
            else:
                self._true_until = 0.0
        return ok


def _dedupe_ordered(items: tuple[str, ...]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(key)
    return tuple(out)


def firewall_rules_for_settings(settings: Settings) -> list[list[str]]:
    """Single entry: same rule list for CLI, shell script, and session_firewall_installed()."""
    bind = settings.public_bind_ip
    blocked_defaults = set(_BLOCKED_DST)
    extra_block = _dedupe_ordered(
        tuple(c for c in settings.firewall_extra_block_cidrs if c.strip() not in blocked_defaults)
    )
    block_hosts = _dedupe_ordered(settings.firewall_block_host_ips)
    ctrl_ip = (
        (settings.goblin_control_sessions_ip or "").strip()
        if settings.goblin_appliance and settings.goblin_proxy_enabled
        else ""
    )
    data_ip = (getattr(settings, "goblin_data_proxy_ip", None) or "").strip()
    return session_firewall_rules(
        settings.goblin_session_subnet,
        settings.goblin_session_bridge,
        bind,
        turn_enabled=settings.turn_enabled,
        proxy_ip=settings.goblin_proxy_ip if settings.goblin_proxy_enabled else None,
        control_sessions_ip=ctrl_ip or None,
        data_proxy_ip=data_ip or None,
        extra_block_cidrs=extra_block,
        block_host_ips=block_hosts,
        chain_prefix=settings.goblin_firewall_chain_prefix,
        turn_port=settings.goblin_turn_port,
        turn_relay_min=settings.goblin_turn_relay_port_min,
        turn_relay_max=settings.goblin_turn_relay_port_max,
    )


def _cli_load_env() -> None:
    import os
    from pathlib import Path

    env_file = (os.environ.get("GOBLIN_ENV_FILE") or "").strip()
    if env_file and Path(env_file).is_file():
        try:
            from dotenv import load_dotenv

            load_dotenv(env_file, override=False)
        except ImportError:
            pass
        return
    try:
        from dotenv import load_dotenv

        if os.path.isfile(".env"):
            load_dotenv(".env", override=False)
    except ImportError:
        pass


def _host_status_path_for_cli(settings: "Settings") -> Path:
    import os

    if os.environ.get("GOBLIN_IN_CONTAINER", "") in ("1", "true", "yes", "on"):
        return Path(settings.goblin_firewall_status_path)
    host_dir = (os.environ.get("GOBLIN_FIREWALL_HOST_DIR") or "").strip()
    if not host_dir:
        raise SystemExit("GOBLIN_FIREWALL_HOST_DIR must be set for host firewall --verify")
    return Path(host_dir) / "firewall.status"


def print_rules_from_settings() -> int:
    from .settings import load_settings

    _cli_load_env()
    settings = load_settings()
    for rule in firewall_rules_for_settings(settings):
        print(" ".join(rule))
    return 0


def rules_fingerprint(rules: list[list[str]]) -> str:
    text = "\n".join(" ".join(r) for r in rules)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def expected_firewall_fingerprint(settings: Settings) -> str:
    return rules_fingerprint(firewall_rules_for_settings(settings))


def write_firewall_status(path: Path, fingerprint: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    ts = int(datetime.now(timezone.utc).timestamp())
    path.write_text(f"hash={fingerprint}\nts={ts}\n", encoding="utf-8")


def read_firewall_status(path: Path) -> tuple[str, int] | None:
    if not path.is_file():
        return None
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    h = ""
    ts = 0
    for line in lines:
        if line.startswith("hash="):
            h = line[5:].strip()
        elif line.startswith("ts="):
            try:
                ts = int(line[3:].strip())
            except ValueError:
                ts = 0
    if not h:
        return None
    return h, ts


def firewall_status_ok(
    settings: Settings,
    *,
    max_age_seconds: int = 900,
) -> bool:
    path = settings.goblin_firewall_status_path
    parsed = read_firewall_status(path)
    if parsed is None:
        return False
    got, ts = parsed
    if got != expected_firewall_fingerprint(settings):
        return False
    if max_age_seconds > 0:
        age = int(datetime.now(timezone.utc).timestamp()) - int(ts)
        if age < 0 or age > int(max_age_seconds):
            return False
    return True


def make_session_firewall_check(
    settings: Settings,
    *,
    probe: Callable[[], bool] | None = None,
) -> Callable[..., bool]:
    """Build a check callable supporting check(fresh=True) for create paths."""
    if settings.goblin_appliance and settings.goblin_firewall_status_path:
        real: Callable[[], bool] = probe or (
            lambda: firewall_status_ok(settings, max_age_seconds=settings.goblin_firewall_status_max_age)
        )
    else:
        real = probe or (lambda: session_firewall_installed(settings))
    cache = SessionFirewallCache(real)

    def check(*, fresh: bool = False) -> bool:
        return cache.check(fresh=fresh)

    return check


def _cli() -> int:
    import os
    import sys

    env_file = os.environ.get("GOBLIN_ENV_FILE", "")
    if env_file:
        try:
            from dotenv import load_dotenv

            load_dotenv(env_file)
        except ImportError:
            pass

    parser = argparse.ArgumentParser(description="Emit iptables rules for Goblin session isolation")
    parser.add_argument("--print", action="store_true", help="Print iptables rule lines (farm generator output)")
    parser.add_argument(
        "--print-expected",
        action="store_true",
        help="Print expected iptables rules from Settings (use inside control container)",
    )
    parser.add_argument("--status-hash", action="store_true", help="Print expected firewall status hash from Settings")
    parser.add_argument("--verify", action="store_true", help="Compare live iptables to generator rules (host only)")
    parser.add_argument(
        "--chain-prefix",
        default=os.environ.get("GOBLIN_FIREWALL_CHAIN_PREFIX", "GOBLIN-SESSIONS"),
        help="iptables custom chain prefix (default GOBLIN-SESSIONS)",
    )
    parser.add_argument("--subnet", default="172.30.0.0/24")
    parser.add_argument("--bridge", default="goblin-sess0")
    parser.add_argument("--bind-ip", required=False)
    parser.add_argument("--turn", action="store_true", help="Allow minimal coturn reachability")
    parser.add_argument(
        "--proxy-ip",
        default="",
        help="When set, allow Caddy (proxy) to reach session Neko on :8080 only",
    )
    parser.add_argument(
        "--data-proxy-ip",
        default="",
        help="SWG data-plane address sessions may reach on :80/:443 (F-018)",
    )
    parser.add_argument(
        "--block-cidr",
        action="append",
        default=[],
        dest="block_cidrs",
        help="Extra egress DROP CIDR (repeatable)",
    )
    parser.add_argument(
        "--block-host",
        action="append",
        default=[],
        dest="block_hosts",
        help="Appliance/gateway host IP to DROP from sessions (repeatable)",
    )
    args = parser.parse_args()
    if args.print_expected:
        return print_rules_from_settings()
    if args.print:
        use_settings = os.environ.get("GOBLIN_APPLIANCE", "") in ("1", "true", "yes", "on")
        use_settings = use_settings or bool((os.environ.get("GOBLIN_ENV_FILE") or "").strip())
        explicit_cli = bool(args.bind_ip) or args.subnet != "172.30.0.0/24" or args.bridge != "goblin-sess0"
        if use_settings and not explicit_cli:
            return print_rules_from_settings()
        prefix = (args.chain_prefix or "GOBLIN-SESSIONS").strip()
        bind = (args.bind_ip or os.environ.get("GOBLIN_BIND_IP") or "").strip()
        if not bind:
            parser.error("the following arguments are required: --bind-ip")
        proxy = (args.proxy_ip or "").strip() or None
        data_proxy = (
            (args.data_proxy_ip or "").strip()
            or (os.environ.get("GOBLIN_DATA_PROXY_IP") or "").strip()
            or None
        )
        for rule in session_firewall_rules(
            args.subnet,
            args.bridge,
            bind,
            turn_enabled=bool(args.turn),
            proxy_ip=proxy,
            data_proxy_ip=data_proxy,
            extra_block_cidrs=tuple(args.block_cidrs or ()),
            block_host_ips=tuple(args.block_hosts or ()),
            chain_prefix=prefix,
        ):
            print(" ".join(rule))
        return 0
    if args.status_hash or args.verify:
        pass
    elif not (args.bind_ip or "").strip():
        parser.error("the following arguments are required: --bind-ip")
    if args.status_hash:
        from .settings import load_settings

        _cli_load_env()
        print(expected_firewall_fingerprint(load_settings()))
        return 0
    if args.verify:
        if os.environ.get("GOBLIN_IN_CONTAINER", "") in ("1", "true", "yes", "on"):
            print(
                "firewall --verify requires live iptables (host only); "
                "use --print-expected and --status-hash inside the control container",
                file=sys.stderr,
            )
            return 1
        from .settings import load_settings

        _cli_load_env()
        settings = load_settings()
        ok = session_firewall_installed(settings)
        path = _host_status_path_for_cli(settings)
        if ok:
            if settings.goblin_appliance:
                if not path.is_file():
                    print(
                        f"firewall status file missing: {path} (run install first)",
                        file=sys.stderr,
                    )
                    return 1
                write_firewall_status(path, expected_firewall_fingerprint(settings))
            return 0
        if path.is_file():
            path.unlink()
        return 1
    proxy = (args.proxy_ip or "").strip() or None
    data_proxy = (
        (args.data_proxy_ip or "").strip()
        or (os.environ.get("GOBLIN_DATA_PROXY_IP") or "").strip()
        or None
    )
    prefix = (args.chain_prefix or "GOBLIN-SESSIONS").strip()
    for rule in session_firewall_rules(
        args.subnet,
        args.bridge,
        args.bind_ip,
        turn_enabled=bool(args.turn),
        proxy_ip=proxy,
        data_proxy_ip=data_proxy,
        extra_block_cidrs=tuple(args.block_cidrs or ()),
        block_host_ips=tuple(args.block_hosts or ()),
        chain_prefix=prefix,
    ):
        print(" ".join(rule))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
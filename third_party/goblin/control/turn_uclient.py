"""Parse turnutils_uclient -v output (coturn 4.6.x on goblin-01)."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass

_CANNOT_ALLOCATE = re.compile(r"Cannot complete Allocation")
_RTV = re.compile(r"clnet_allocate:\s*rtv=(\d+)", re.IGNORECASE)
_FORBIDDEN_PEER = re.compile(r"403\s*\(Forbidden IP\)", re.IGNORECASE)


@dataclass(frozen=True)
class UclientResult:
    output: str
    returncode: int


def uclient_output_summary(result: UclientResult, *, tail_lines: int = 20) -> str:
    tail = _uclient_tail(result.output, tail_lines)
    return f"rc={result.returncode}; last {tail_lines} lines:\n{tail}"


def _uclient_tail(text: str, n: int = 20) -> str:
    lines = (text or "").splitlines()
    return "\n".join(lines[-n:]) if lines else "(no output)"


def run_turnutils_uclient(
    *,
    container: str,
    host: str,
    username: str,
    password: str,
    port: int = 3478,
    peer: str | None = None,
    client_to_client: bool = True,
    verbose: bool = True,
) -> UclientResult:
    probe = subprocess.run(
        ["docker", "exec", container, "sh", "-c", "command -v turnutils_uclient"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if probe.returncode != 0:
        return UclientResult(
            output="turnutils_uclient not found in coturn container",
            returncode=int(probe.returncode or 127),
        )
    cmd = [
        "docker",
        "exec",
        container,
        "turnutils_uclient",
    ]
    if verbose:
        cmd.append("-v")
    if client_to_client:
        cmd.append("-y")
    cmd.extend(["-n", "1", "-u", username, "-w", password, "-p", str(port)])
    if peer:
        cmd.extend(["-e", peer])
    cmd.append(host)
    uclient_timeout = 35.0 if host in ("127.0.0.1", "::1", "localhost") else 90.0
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=uclient_timeout)
    except subprocess.TimeoutExpired:
        return UclientResult(
            output=f"turnutils_uclient timed out after {int(uclient_timeout)}s (host={host})",
            returncode=124,
        )
    out = (proc.stdout or "") + (proc.stderr or "")
    return UclientResult(output=out, returncode=int(proc.returncode))


def auth_accepted(text: str) -> bool:
    """Minted credential: ALLOCATE completed (non-zero rtv), not 'Cannot complete Allocation'."""
    blob = text or ""
    if _CANNOT_ALLOCATE.search(blob):
        return False
    return any(int(m.group(1)) != 0 for m in _RTV.finditer(blob))


def auth_rejected(text: str) -> bool:
    """Wrong or expired credential."""
    return bool(_CANNOT_ALLOCATE.search(text or ""))


def peer_denied(text: str) -> bool:
    """Relay refused a private peer (denied-peer-ip)."""
    return bool(_FORBIDDEN_PEER.search(text or ""))


# Deploy script still names this check; same predicate as auth_accepted.
allocate_succeeded = auth_accepted
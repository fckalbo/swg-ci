"""Redacted appliance-sim log capture (no full docker inspect Config.Env)."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

_REDACT_PATTERNS = (
    re.compile(
        r"(?i)\b(?:GOBLIN_(?:OPERATOR|HOP|OWNER)_TOKEN|GOBLIN_TURN_SECRET|TOKEN|SECRET|password)=[^\s\"']+"
    ),
    re.compile(r"(?i)\bt=[A-Za-z0-9._-]{8,}\b"),
    re.compile(r'(?i)"(?:operator|hop|owner|turn)[_-]?secret"\s*:\s*"[^"]+"'),
)


def sanitize_log_text(text: str) -> str:
    out = text

    def _sub(m: re.Match[str]) -> str:
        s = m.group(0)
        if "=" in s:
            return s.split("=", 1)[0] + "=REDACTED"
        return "REDACTED"

    for pat in _REDACT_PATTERNS:
        out = pat.sub(_sub, out)
    return out


def minimal_inspect_record(raw: dict[str, Any]) -> dict[str, Any]:
    host_cfg = raw.get("HostConfig") or {}
    net = raw.get("NetworkSettings") or {}
    networks = net.get("Networks") or {}
    slim_net: dict[str, Any] = {}
    for name, cfg in networks.items():
        if isinstance(cfg, dict):
            slim_net[name] = {
                k: cfg.get(k)
                for k in (
                    "IPAddress",
                    "IPPrefixLen",
                    "Gateway",
                    "MacAddress",
                    "NetworkID",
                )
                if cfg.get(k) is not None
            }
    mounts = raw.get("Mounts")
    if mounts is None:
        binds = host_cfg.get("Binds")
        if binds is not None:
            mounts = [{"Type": "bind", "Source": b.split(":")[0] if isinstance(b, str) else b} for b in binds]
    return {
        "Name": raw.get("Name"),
        "RestartCount": raw.get("RestartCount"),
        "State": raw.get("State"),
        "Mounts": mounts,
        "HostConfig": {"Binds": host_cfg.get("Binds")},
        "NetworkSettings": {"Networks": slim_net} if slim_net else {},
    }


def redacted_inspect_from_raw(raw: list[dict[str, Any]]) -> dict[str, Any]:
    if not raw:
        return {}
    return minimal_inspect_record(raw[0])


def redacted_inspect_json(container: str) -> str:
    proc = subprocess.run(
        ["docker", "inspect", container],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return proc.stderr or proc.stdout or "{}"
    data = json.loads(proc.stdout)
    return json.dumps(redacted_inspect_from_raw(data), indent=2) + "\n"


def save_container_logs(container: str, dest: Path) -> None:
    proc = subprocess.run(
        ["docker", "logs", container],
        capture_output=True,
        text=True,
        check=False,
    )
    body = (proc.stdout or "") + (proc.stderr or "")
    dest.write_text(sanitize_log_text(body), encoding="utf-8")


def save_container_inspect(container: str, dest: Path) -> None:
    dest.write_text(redacted_inspect_json(container), encoding="utf-8")


def _safe_basename(name: str) -> str:
    return (name or "unknown").lstrip("/").replace("/", "_")


def _compose_argv(compose_files: list[str], env_file: str, project: str) -> list[str]:
    argv = ["docker", "compose", "-p", project]
    for path in compose_files:
        argv.extend(["-f", path])
    argv.extend(["--env-file", env_file])
    return argv


def _parse_compose_ps(stdout: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("["):
            rows.extend(json.loads(text))
            continue
        rows.append(json.loads(text))
    return rows


def _container_name(row: dict[str, Any]) -> str:
    name = (row.get("Name") or row.get("Names") or "").strip()
    if not name and row.get("ID"):
        return str(row["ID"])
    return name.lstrip("/")


def compose_ps_rows(compose_files: list[str], env_file: str, project: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [*(_compose_argv(compose_files, env_file, project)), "ps", "-a", "--format", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return []
    return _parse_compose_ps(proc.stdout)


def capture_compose_project_logs(dest_dir: Path, compose_files: list[str], env_file: str, project: str) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    for row in compose_ps_rows(compose_files, env_file, project):
        name = _container_name(row)
        if not name:
            continue
        base = _safe_basename(name)
        save_container_logs(name, dest_dir / f"{base}.log")
        save_container_inspect(name, dest_dir / f"{base}.inspect.json")


def fetch_container_log_tail(container: str, lines: int = 30) -> str:
    proc = subprocess.run(
        ["docker", "logs", "--tail", str(lines), container],
        capture_output=True,
        text=True,
        check=False,
    )
    body = (proc.stdout or "") + (proc.stderr or "")
    return sanitize_log_text(body)


def emit_failed_oneshot_tails(
    compose_files: list[str],
    env_file: str,
    project: str,
    *,
    tail_lines: int = 30,
) -> None:
    import sys

    for row in compose_ps_rows(compose_files, env_file, project):
        state = str(row.get("State") or "").lower()
        exit_code = row.get("ExitCode")
        try:
            code = int(exit_code) if exit_code is not None else 0
        except (TypeError, ValueError):
            code = 0
        if state not in {"exited", "dead"} or code == 0:
            continue
        name = _container_name(row)
        if not name:
            continue
        service = row.get("Service") or name
        tail = fetch_container_log_tail(name, tail_lines)
        print(f"--- {service} ({name}) exit {code} (last {tail_lines} log lines, redacted) ---", file=sys.stderr)
        if tail.strip():
            print(tail, file=sys.stderr)
        else:
            print("(no log output)", file=sys.stderr)


def _cli() -> int:
    import sys

    if len(sys.argv) < 2:
        return 2
    cmd = sys.argv[1]
    if cmd == "logs" and len(sys.argv) == 4:
        save_container_logs(sys.argv[2], Path(sys.argv[3]))
        return 0
    if cmd == "inspect" and len(sys.argv) == 4:
        save_container_inspect(sys.argv[2], Path(sys.argv[3]))
        return 0
    if cmd == "capture-compose" and len(sys.argv) == 6:
        project = (os.environ.get("COMPOSE_PROJECT_NAME") or "").strip()
        if not project:
            from pathlib import Path as P

            for line in P(sys.argv[5]).read_text(encoding="utf-8").splitlines():
                if line.startswith("COMPOSE_PROJECT_NAME="):
                    project = line.split("=", 1)[1].strip()
                    break
        if not project:
            return 2
        capture_compose_project_logs(
            Path(sys.argv[2]),
            [sys.argv[3], sys.argv[4]],
            sys.argv[5],
            project,
        )
        return 0
    if cmd == "failed-oneshot-tails" and len(sys.argv) == 5:
        project = (os.environ.get("COMPOSE_PROJECT_NAME") or "").strip()
        if not project:
            from pathlib import Path as P

            for line in P(sys.argv[4]).read_text(encoding="utf-8").splitlines():
                if line.startswith("COMPOSE_PROJECT_NAME="):
                    project = line.split("=", 1)[1].strip()
                    break
        if not project:
            return 2
        emit_failed_oneshot_tails([sys.argv[2], sys.argv[3]], sys.argv[4], project)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
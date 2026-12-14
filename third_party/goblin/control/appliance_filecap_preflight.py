"""Pre-flight: image file capabilities must fit each service cap_drop/cap_add bounding set."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

# getcap(8) suffix after cap_* names, e.g. cap_net_bind_service=ep
_GETCAP_CAP_RE = re.compile(r"\b(cap_[a-z0-9_]+)=[epi]+", re.IGNORECASE)


def linux_cap_token_to_docker(name: str) -> str:
    """cap_net_bind_service -> NET_BIND_SERVICE (compose cap_add spelling)."""
    base = name[4:] if name.lower().startswith("cap_") else name
    return base.upper()


def parse_getcap_output(text: str) -> frozenset[str]:
    caps: set[str] = set()
    for match in _GETCAP_CAP_RE.finditer(text or ""):
        caps.add(linux_cap_token_to_docker(match.group(1)))
    return frozenset(caps)


def bounding_cap_set(svc: dict[str, Any]) -> frozenset[str] | None:
    drop = [str(x).upper() for x in (svc.get("cap_drop") or [])]
    if "ALL" not in drop:
        return None
    add = {str(x).upper() for x in (svc.get("cap_add") or [])}
    return frozenset(add)


def _command_blob(svc: dict[str, Any], image_cfg: dict[str, Any]) -> str:
    cmd = svc.get("command") if svc.get("command") is not None else image_cfg.get("Cmd")
    entry = svc.get("entrypoint") if svc.get("entrypoint") is not None else image_cfg.get("Entrypoint")
    parts: list[str] = []
    if entry:
        parts.extend(entry if isinstance(entry, list) else [str(entry)])
    if cmd:
        parts.extend(cmd if isinstance(cmd, list) else [str(cmd)])
    return " ".join(str(p) for p in parts)


def candidate_binaries(service: str, svc: dict[str, Any], image_cfg: dict[str, Any]) -> list[str]:
    blob = _command_blob(svc, image_cfg)
    blob_lower = blob.lower()
    paths: list[str] = []
    if "caddy" in blob_lower:
        paths.append("/usr/bin/caddy")
    if "turnserver" in blob_lower:
        paths.append("/usr/bin/turnserver")
    cmd = svc.get("command") if svc.get("command") is not None else image_cfg.get("Cmd") or []
    if isinstance(cmd, str):
        return list(dict.fromkeys(paths))
    if cmd and isinstance(cmd, list):
        head = str(cmd[0])
        if head in {"python", "python3", "/usr/local/bin/python", "sh", "/bin/sh", "chmod", "chown"}:
            return list(dict.fromkeys(paths))
        if head.startswith("/"):
            paths.append(head)
        elif head not in {"sh", "bash"}:
            paths.append(f"/usr/bin/{head}")
    if service == "goblin-proxy" and "/usr/bin/caddy" not in paths:
        paths.append("/usr/bin/caddy")
    if service == "goblin-turn" and "/usr/bin/turnserver" not in paths:
        paths.append("/usr/bin/turnserver")
    return list(dict.fromkeys(paths))


def _default_extract_binary(image: str, path: str) -> bytes | None:
    proc = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "cat", image, path],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout


def _default_host_getcap(path: str) -> str:
    proc = subprocess.run(["getcap", path], capture_output=True, text=True, check=False)
    return (proc.stdout or "") + (proc.stderr or "")


def file_caps_on_path(
    image: str,
    path: str,
    *,
    extract_binary: Callable[[str, str], bytes | None] | None = None,
    host_getcap: Callable[[str], str] | None = None,
) -> frozenset[str]:
    extract = extract_binary or _default_extract_binary
    getcap = host_getcap or _default_host_getcap
    blob = extract(image, path)
    if not blob:
        return frozenset()
    suffix = Path(path).name or "bin"
    fd, tmp = tempfile.mkstemp(prefix="goblin-filecap-", suffix=f"-{suffix}")
    os.close(fd)
    try:
        Path(tmp).write_bytes(blob)
        os.chmod(tmp, 0o755)
        return parse_getcap_output(getcap(tmp))
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def image_config(image: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["docker", "image", "inspect", "-f", "{{json .Config}}", image],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    try:
        return json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return {}


@dataclass(frozen=True)
class FilecapViolation:
    service: str
    image: str
    binary: str
    file_caps: frozenset[str]
    bounding: frozenset[str]
    detail: str


def check_service_filecaps(
    name: str,
    svc: dict[str, Any],
    *,
    file_caps_on_path_fn: Callable[[str, str], frozenset[str]] | None = None,
    image_config_fn: Callable[[str], dict[str, Any]] | None = None,
) -> list[FilecapViolation]:
    caps_fn = file_caps_on_path_fn or file_caps_on_path
    cfg_fn = image_config_fn or image_config
    bounding = bounding_cap_set(svc)
    if bounding is None:
        return []
    image = str(svc.get("image") or "").strip()
    if not image:
        return []
    icfg = cfg_fn(image)
    violations: list[FilecapViolation] = []
    for binary in candidate_binaries(name, svc, icfg):
        file_caps = caps_fn(image, binary)
        if not file_caps:
            continue
        missing = frozenset(c for c in file_caps if c not in bounding)
        if not missing:
            continue
        detail = (
            f"binary {binary} has file capabilities {', '.join(sorted(file_caps))} "
            f"but service bounding set is cap_drop ALL with cap_add "
            f"{', '.join(sorted(bounding)) or '(none)'} — missing "
            f"{', '.join(sorted(missing))} (exec fails with EPERM/exit 126)"
        )
        violations.append(
            FilecapViolation(
                service=name,
                image=image,
                binary=binary,
                file_caps=file_caps,
                bounding=bounding,
                detail=detail,
            )
        )
    return violations


def check_compose_config(
    config: dict[str, Any],
    *,
    file_caps_on_path_fn: Callable[[str, str], frozenset[str]] | None = None,
    image_config_fn: Callable[[str], dict[str, Any]] | None = None,
) -> list[FilecapViolation]:
    services = config.get("services") or {}
    out: list[FilecapViolation] = []
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        out.extend(
            check_service_filecaps(
                name,
                svc,
                file_caps_on_path_fn=file_caps_on_path_fn,
                image_config_fn=image_config_fn,
            )
        )
    return out


def format_violations(items: list[FilecapViolation]) -> str:
    return "\n".join(f"{v.service}: image={v.image} — {v.detail}" for v in items)


def _cli() -> int:
    path = (sys.argv[1] if len(sys.argv) > 1 else "").strip()
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    else:
        data = json.load(sys.stdin)
    violations = check_compose_config(data)
    if violations:
        print(format_violations(violations), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
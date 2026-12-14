"""Pre-flight: host bind sources must be accessible by each service uid/gids (mode bits only)."""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .appliance_identity import (
    ServiceIdentity,
    image_config_user,
    image_id_as,
    resolve_service_identity,
)


@dataclass(frozen=True)
class BindViolation:
    service: str
    source: str
    uid: int
    gid: int
    detail: str
    mode: str
    owner: str


def _parse_user(user: str | None, default_uid: int | None, default_gid: int | None) -> tuple[int, int]:
    raw = (user or "").strip()
    if raw:
        if ":" in raw:
            u, g = raw.split(":", 1)
            return int(u), int(g)
        return int(raw), int(raw)
    if default_uid is not None and default_gid is not None:
        return int(default_uid), int(default_gid)
    return 0, 0


def _bind_mounts(service: dict[str, Any]) -> list[tuple[str, bool]]:
    out: list[tuple[str, bool]] = []
    for vol in service.get("volumes") or []:
        if isinstance(vol, str):
            parts = vol.split(":")
            if len(parts) < 2:
                continue
            src = parts[0]
            ro = len(parts) >= 3 and parts[2] == "ro"
            if src.startswith("/") or src.startswith("."):
                out.append((os.path.expanduser(src), ro))
            continue
        if isinstance(vol, dict) and (vol.get("type") or "volume") == "bind":
            src = vol.get("source") or ""
            if src:
                ro = bool(vol.get("read_only"))
                out.append((src, ro))
    return out


def _file_meta(path: Path) -> tuple[str, str]:
    try:
        st = path.stat()
    except OSError as exc:
        return "?", f"? ({exc})"
    mode = stat.S_IMODE(st.st_mode)
    return f"{mode:04o}", f"{st.st_uid}:{st.st_gid}"


def _access_class(st: os.stat_result, uid: int, gids: set[int]) -> tuple[str, int]:
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == uid:
        return "owner", (mode >> 6) & 0o7
    if st.st_gid in gids:
        return "group", (mode >> 3) & 0o7
    return "other", mode & 0o7


def _required_bits(is_dir: bool, is_sock: bool, read_only: bool) -> tuple[int, str]:
    if is_sock:
        return stat.S_IRUSR | stat.S_IWUSR, "read+write (socket)"
    if is_dir:
        if read_only:
            return stat.S_IRUSR | stat.S_IXUSR, "read+execute (directory)"
        return stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR, "read+write+execute (directory)"
    if read_only:
        return stat.S_IRUSR, "read (file)"
    return stat.S_IRUSR | stat.S_IWUSR, "read+write (file)"


def _bit_name(bit: int) -> str:
    if bit == stat.S_IRUSR:
        return "read"
    if bit == stat.S_IWUSR:
        return "write"
    if bit == stat.S_IXUSR:
        return "execute"
    return f"mode-{bit:o}"


def _cap_list(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, str):
        return [raw.strip().upper()]
    return [str(x).strip().upper() for x in raw]


def _dac_override_active(uid: int, service: dict[str, Any]) -> bool:
    if uid != 0:
        return False
    cap_drop = _cap_list(service.get("cap_drop"))
    if "ALL" in cap_drop:
        return False
    if "DAC_OVERRIDE" in cap_drop:
        return False
    return True


def _nibble_has(effective: int, bit: int) -> bool:
    shift = {stat.S_IRUSR: 2, stat.S_IWUSR: 1, stat.S_IXUSR: 0}[bit]
    return bool(effective & (1 << shift))


def check_access_from_stat(
    st: os.stat_result,
    *,
    uid: int,
    primary_gid: int,
    extra_gids: tuple[int, ...] = (),
    read_only: bool,
    dac_override: bool = False,
) -> str | None:
    if dac_override:
        return None
    gids = {int(primary_gid), *[int(g) for g in extra_gids]}
    acl, effective = _access_class(st, uid, gids)
    is_dir = stat.S_ISDIR(st.st_mode)
    is_sock = stat.S_ISSOCK(st.st_mode)
    need, need_label = _required_bits(is_dir, is_sock, read_only)
    missing = [
        b
        for b in (stat.S_IRUSR, stat.S_IWUSR, stat.S_IXUSR)
        if (need & b) and not _nibble_has(effective, b)
    ]
    if missing:
        names = ", ".join(_bit_name(b) for b in missing)
        return (
            f"missing {names} via {acl} (effective {effective:03o}, need {need_label}); "
            f"uid={uid} gids={sorted(gids)}"
        )
    return None


def _fake_stat(*, mode: int, uid: int, gid: int) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, uid, gid, 0, 0, 0, 0))


def check_bind_access(
    source: str,
    *,
    uid: int,
    primary_gid: int,
    extra_gids: tuple[int, ...] = (),
    read_only: bool,
    dac_override: bool = False,
) -> str | None:
    path = Path(source)
    if not path.exists():
        return f"source does not exist: {source}"
    try:
        st = path.stat()
    except OSError as exc:
        return f"cannot stat source: {exc}"
    return check_access_from_stat(
        st,
        uid=uid,
        primary_gid=primary_gid,
        extra_gids=extra_gids,
        read_only=read_only,
        dac_override=dac_override,
    )


def check_compose_config(
    config: dict[str, Any],
    *,
    image_config_user: Callable[[str], str] | None = None,
    image_id_as: Callable[[str, str | None], tuple[int, int, tuple[int, ...]]] | None = None,
) -> list[BindViolation]:
    services = config.get("services") or {}
    violations: list[BindViolation] = []
    defaults = config.get("x-goblin-defaults") or {}

    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        binds = _bind_mounts(svc)
        if not binds:
            continue
        if image_config_user is not None and image_id_as is not None:
            ident = resolve_service_identity(
                svc,
                image_config_user=image_config_user,
                image_id_as=image_id_as,
            )
        else:
            uid, gid = _parse_user(
                svc.get("user"),
                defaults.get("uid"),
                defaults.get("gid"),
            )
            ident = ServiceIdentity(
                uid=uid,
                primary_gid=gid,
                supplementary_gids=tuple(
                    int(g) for g in (svc.get("group_add") or []) if str(g).isdigit()
                ),
            )
        dac_override = _dac_override_active(ident.uid, svc)
        for source, read_only in binds:
            err = check_bind_access(
                source,
                uid=ident.uid,
                primary_gid=ident.primary_gid,
                extra_gids=ident.supplementary_gids,
                read_only=read_only,
                dac_override=dac_override,
            )
            if err:
                mode, owner = _file_meta(Path(source))
                violations.append(
                    BindViolation(
                        service=name,
                        source=source,
                        uid=ident.uid,
                        gid=ident.primary_gid,
                        detail=err,
                        mode=mode,
                        owner=owner,
                    )
                )
    return violations


def format_violations(items: list[BindViolation]) -> str:
    lines = []
    for v in items:
        lines.append(
            f"{v.service}: bind source={v.source} uid={v.uid} mode={v.mode} owner={v.owner} — {v.detail}"
        )
    return "\n".join(lines)


def _cli() -> int:
    path = (sys.argv[1] if len(sys.argv) > 1 else "").strip()
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    else:
        data = json.load(sys.stdin)
    violations = check_compose_config(
        data,
        image_config_user=image_config_user,
        image_id_as=image_id_as,
    )
    if violations:
        print(format_violations(violations), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
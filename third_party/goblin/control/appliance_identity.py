"""Resolve container uid/gid/groups for bind preflight (compose user + image + group_add)."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class ServiceIdentity:
    uid: int
    primary_gid: int
    supplementary_gids: tuple[int, ...]


_NUMERIC_USER_RE = re.compile(r"^\d+$")
_UID_GID_RE = re.compile(r"^(\d+):(\d+)$")


def _parse_group_add(svc: dict[str, Any]) -> list[int]:
    return [int(g) for g in (svc.get("group_add") or []) if str(g).isdigit()]


def _merge_supplementary(primary_gid: int, *buckets: tuple[int, ...]) -> tuple[int, ...]:
    gids: set[int] = set()
    for bucket in buckets:
        gids.update(int(g) for g in bucket if g is not None)
    gids.discard(primary_gid)
    return tuple(sorted(gids))


def parse_compose_user_field(raw: str) -> str:
    return raw.strip()


def compose_user_to_run_as(raw: str) -> str:
    """User spec for docker run --user (matches compose `user:`)."""
    text = parse_compose_user_field(raw)
    if _UID_GID_RE.match(text):
        return text
    if _NUMERIC_USER_RE.match(text):
        return text
    return text


def resolve_compose_user_numeric(raw: str) -> tuple[int, int] | None:
    text = parse_compose_user_field(raw)
    match = _UID_GID_RE.match(text)
    if match:
        return int(match.group(1)), int(match.group(2))
    if _NUMERIC_USER_RE.match(text):
        n = int(text)
        return n, n
    return None


def resolve_service_identity(
    svc: dict[str, Any],
    *,
    image_config_user: Callable[[str], str],
    image_id_as: Callable[[str, str | None], tuple[int, int, tuple[int, ...]]],
) -> ServiceIdentity:
    image = str(svc.get("image") or "").strip()
    group_add = tuple(_parse_group_add(svc))
    compose_raw = str(svc.get("user") or "").strip()

    if compose_raw:
        numeric = resolve_compose_user_numeric(compose_raw)
        if numeric is not None:
            uid, gid = numeric
            return ServiceIdentity(
                uid=uid,
                primary_gid=gid,
                supplementary_gids=_merge_supplementary(gid, group_add),
            )
        uid, gid, img_groups = image_id_as(image, compose_user_to_run_as(compose_raw))
        return ServiceIdentity(
            uid=uid,
            primary_gid=gid,
            supplementary_gids=_merge_supplementary(gid, group_add, img_groups),
        )

    if not image:
        return ServiceIdentity(uid=0, primary_gid=0, supplementary_gids=group_add)

    cfg_user = (image_config_user(image) or "").strip() or None
    run_as = compose_user_to_run_as(cfg_user) if cfg_user else None
    uid, gid, img_groups = image_id_as(image, run_as)
    return ServiceIdentity(
        uid=uid,
        primary_gid=gid,
        supplementary_gids=_merge_supplementary(gid, group_add, img_groups),
    )


def _parse_id_output(text: str) -> tuple[int, int, tuple[int, ...]]:
    uid = gid = 0
    groups: tuple[int, ...] = ()
    for line in text.strip().splitlines():
        if line.startswith("uid="):
            uid = int(line.split("(", 1)[0].split("=", 1)[1])
        elif line.startswith("gid="):
            gid = int(line.split("(", 1)[0].split("=", 1)[1])
        elif line.startswith("groups="):
            raw = line.split("=", 1)[1].strip()
            if raw:
                groups = tuple(int(part.split("(", 1)[0]) for part in raw.split(",") if part.strip())
    return uid, gid, groups


def image_config_user(image: str) -> str:
    proc = subprocess.run(
        ["docker", "image", "inspect", "-f", "{{.Config.User}}", image],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    return (proc.stdout or "").strip()


def image_id_as(image: str, user_spec: str | None) -> tuple[int, int, tuple[int, ...]]:
    cmd = ["docker", "run", "--rm", "--entrypoint", "id"]
    if user_spec:
        cmd.extend(["--user", user_spec])
    cmd.append(image)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return 0, 0, ()
    return _parse_id_output(proc.stdout or "")


def resolve_image_user(image: str) -> tuple[int, int]:
    """Backward-compatible helper for tests/CLI that only need uid:gid."""
    ident = resolve_service_identity(
        {"image": image},
        image_config_user=image_config_user,
        image_id_as=image_id_as,
    )
    return ident.uid, ident.primary_gid


def resolve_image_groups(image: str) -> tuple[int, ...]:
    cfg = image_config_user(image)
    run_as = compose_user_to_run_as(cfg) if cfg else None
    _, gid, groups = image_id_as(image, run_as)
    extra = tuple(g for g in groups if g != gid)
    return extra
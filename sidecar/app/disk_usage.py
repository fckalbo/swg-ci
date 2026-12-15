"""W4-HW-d: disk usage breakdown for System › Health (logs/activity/evidence/backups/images)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

WARN_PERCENT = 80
CRIT_PERCENT = 90

_CATEGORY_RELS: dict[str, tuple[str, ...]] = {
    "logs": ("var/log", "var/lib/amastan/logs", "var/lib/amastan/data/logs"),
    "activity": ("var/lib/amastan/activity", "var/lib/amastan/mongo", "var/lib/amastan/data/activity"),
    "evidence": ("var/lib/amastan/evidence", "var/lib/amastan/dlp", "var/lib/amastan/data/evidence"),
    "backups": ("var/lib/amastan/backup", "var/lib/amastan/backups", "var/lib/amastan/data/backups"),
    "images": ("var/lib/docker", "var/lib/amastan/images"),
}


def _root() -> Path:
    override = os.environ.get("AMASTAN_DISK_USAGE_ROOT", "").strip()
    return Path(override) if override else Path("/")


def _dir_size(path: Path) -> int:
    total = 0
    try:
        for p in path.rglob("*"):
            try:
                if p.is_file() and not p.is_symlink():
                    total += p.stat().st_size
            except OSError:
                continue
    except OSError:
        return 0
    return total


def _statvfs(path: Path) -> tuple[int, int]:
    """Return (total_bytes, used_bytes) from the filesystem that holds path."""
    try:
        st = os.statvfs(path)
        total = int(st.f_blocks * st.f_frsize)
        free = int(st.f_bfree * st.f_frsize)
        used = total - free if total >= free else 0
        return total, used
    except OSError:
        return 0, 0


def data_disk_missing(*, root: Path | None = None) -> bool:
    base = root if root is not None else _root()
    marker = base / "run/amastan/data-disk-missing"
    if str(base) == "/":
        marker = Path("/run/amastan/data-disk-missing")
    return marker.is_file()


def retention_disk_percent() -> int:
    """Keep-within X% of the disk for logs/activity (W4-HW-d). 0 = days-only."""
    raw = os.environ.get("RETENTION_DISK_PERCENT", "").strip()
    if not raw:
        return 0
    try:
        n = int(raw)
    except ValueError:
        return 0
    return n if n in (10, 20, 50, 80) else 0


def _prune_oldest_files(dir_path: Path, *, need_bytes: int) -> int:
    """Delete oldest regular files under dir_path until need_bytes freed. Returns bytes removed."""
    files: list[tuple[float, Path, int]] = []
    try:
        for p in dir_path.rglob("*"):
            try:
                if p.is_file() and not p.is_symlink():
                    st = p.stat()
                    files.append((st.st_mtime, p, st.st_size))
            except OSError:
                continue
    except OSError:
        return 0
    files.sort(key=lambda x: x[0])  # oldest first
    freed = 0
    for _, p, sz in files:
        if freed >= need_bytes:
            break
        try:
            p.unlink()
            freed += sz
        except OSError:
            continue
    return freed


def enforce_retention_disk_cap(*, root: Path | None = None, cap_percent: int | None = None) -> dict[str, Any]:
    """Prune logs/activity when filesystem used% exceeds the keep-within cap."""
    base = root if root is not None else _root()
    cap = retention_disk_percent() if cap_percent is None else cap_percent
    if cap <= 0:
        return {"pruned": False, "cap_percent": 0, "freed_bytes": 0}
    stat_path = base if str(base) != "/" else Path("/")
    total, used = _statvfs(stat_path)
    if total <= 0:
        return {"pruned": False, "cap_percent": cap, "freed_bytes": 0}
    limit = (total * cap) // 100
    if used <= limit:
        return {"pruned": False, "cap_percent": cap, "freed_bytes": 0, "used_bytes": used, "limit_bytes": limit}
    need = used - limit
    freed = 0
    for rel in (
        "var/log",
        "var/lib/amastan/logs",
        "var/lib/amastan/data/logs",
        "var/lib/amastan/activity",
        "var/lib/amastan/data/activity",
    ):
        if freed >= need:
            break
        freed += _prune_oldest_files(base / rel, need_bytes=need - freed)
    return {"pruned": freed > 0, "cap_percent": cap, "freed_bytes": freed, "used_bytes": used, "limit_bytes": limit}


def collect_disk_usage(*, root: Path | None = None) -> dict[str, Any]:
    base = root if root is not None else _root()
    # Enforce keep-within cap for logs/activity before measuring (never fill silently).
    cap = retention_disk_percent()
    if cap > 0:
        enforce_retention_disk_cap(root=base, cap_percent=cap)
    by: dict[str, int] = {}
    for name, rels in _CATEGORY_RELS.items():
        c = 0
        for rel in rels:
            c += _dir_size(base / rel)
        by[name] = c
    # Alerts use real filesystem used/total (statvfs); categories are breakdown only.
    stat_path = base if str(base) != "/" else Path("/")
    total, used = _statvfs(stat_path)
    pct = int((used * 100) / total) if total > 0 else 0
    alert = ""
    if pct >= CRIT_PERCENT:
        alert = "crit"
    elif pct >= WARN_PERCENT:
        alert = "warn"
    missing = data_disk_missing(root=base)
    out: dict[str, Any] = {
        "total_bytes": total,
        "used_bytes": used,
        "used_percent": pct,
        "by_category": by,
        "alert": alert,
        "warn_percent": WARN_PERCENT,
        "crit_percent": CRIT_PERCENT,
        "retention_disk_percent": cap,
        "grow_volume": os.environ.get("AMASTAN_GROW_LV", "vg0/docker"),
    }
    if missing:
        out["data_disk_missing"] = True
        out["data_disk_message"] = "data disk missing"
        # Honest: systemd journals and host /var/log stay on the root disk LVs.
        out["journals_location"] = "system journals stay on the root disk"
        out["data_disk_journals_note"] = "system journals stay on the root disk"
    return out

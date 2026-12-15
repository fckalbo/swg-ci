"""W4-HW-d P2: disk 80/90 alerts use real filesystem used/total (statvfs), not category sum."""

from pathlib import Path
from unittest import mock

from sidecar.app.disk_usage import CRIT_PERCENT, WARN_PERCENT, collect_disk_usage


def test_alert_uses_statvfs_used_not_category_sum(tmp_path: Path):
    def put(rel: str, n: int) -> None:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x" * n)

    put("var/log/a", 10)  # category sum is tiny
    # Fake statvfs: disk is 90% full even though categories only count 10 bytes.
    class st:
        f_blocks = 1000
        f_bfree = 100
        f_bavail = 100
        f_frsize = 1024

    with mock.patch("os.statvfs", return_value=st()):
        out = collect_disk_usage(root=tmp_path)
    total = 1000 * 1024
    used = (1000 - 100) * 1024
    assert out["total_bytes"] == total
    assert out["used_bytes"] == used
    assert out["used_percent"] == int((used * 100) / total)
    assert out["used_percent"] >= WARN_PERCENT
    assert out["alert"] in ("warn", "crit")
    # Categories remain a breakdown only.
    assert out["by_category"]["logs"] == 10
    assert sum(out["by_category"].values()) == 10
    assert sum(out["by_category"].values()) != out["used_bytes"]


def test_thresholds_unchanged():
    assert WARN_PERCENT == 80
    assert CRIT_PERCENT == 90

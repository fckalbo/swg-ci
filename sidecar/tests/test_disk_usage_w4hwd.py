"""W4-HW-d disk usage breakdown and alert thresholds."""

from pathlib import Path

from sidecar.app.disk_usage import CRIT_PERCENT, WARN_PERCENT, collect_disk_usage


def test_thresholds():
    assert WARN_PERCENT == 80
    assert CRIT_PERCENT == 90


def test_collect_categories(tmp_path: Path):
    def put(rel: str, n: int) -> None:
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x" * n)

    put("var/log/a", 40)
    put("var/lib/amastan/activity/b", 20)
    put("var/lib/amastan/evidence/c", 10)
    put("var/lib/amastan/backup/d", 10)
    put("var/lib/docker/e", 5)

    # Categories are the breakdown only; used_bytes/alerts come from statvfs of the filesystem
    # (asserted exactly in test_disk_usage_statvfs_w4hwd_r2.py), so they are not compared here.
    out = collect_disk_usage(root=tmp_path)
    assert out["by_category"]["logs"] == 40
    assert out["by_category"]["activity"] == 20
    assert out["by_category"]["evidence"] == 10
    assert out["by_category"]["backups"] == 10
    assert out["by_category"]["images"] == 5
    assert sum(out["by_category"].values()) == 85
    assert "alert" in out

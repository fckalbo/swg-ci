"""W4-HW-d P4: disk-grow API must require superadmin (matches Health grow button)."""

from pathlib import Path


def test_disk_grow_requires_superadmin():
    src = Path(__file__).resolve().parents[1] / "app" / "metrics_api.py"
    text = src.read_text(encoding="utf-8")
    idx = text.find('"/disk-grow"')
    assert idx != -1, "disk-grow route missing"
    window = text[idx : idx + 400]
    assert 'require_role("superadmin")' in window or "require_role('superadmin')" in window, (
        "POST /disk-grow must use require_role(\"superadmin\"), got:\n" + window
    )

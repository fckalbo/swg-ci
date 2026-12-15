#!/usr/bin/env python3
"""W4-HW-d r3 P2: disk_usage reports journals stay on the root disk when data disk missing."""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from sidecar.app.disk_usage import collect_disk_usage  # noqa: E402


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="journals-r3-") as tmp:
        root = Path(tmp)
        (root / "run" / "amastan").mkdir(parents=True)
        (root / "run" / "amastan" / "data-disk-missing").write_text(
            "data disk missing\n", encoding="utf-8"
        )
        out = collect_disk_usage(root=root)
        assert out.get("data_disk_missing") is True, out
        msg = (out.get("data_disk_message") or "").lower()
        assert "data disk missing" in msg, out
        journals = (
            out.get("journals_location")
            or out.get("data_disk_journals_note")
            or ""
        ).lower()
        assert "journal" in journals, f"missing journals honesty: {out}"
        assert "root" in journals, f"journals note must mention root disk: {out}"
    print("test_w4hwd_journals_note_r3: OK")


if __name__ == "__main__":
    main()

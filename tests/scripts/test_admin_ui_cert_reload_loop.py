"""W2-K2: Admin UI entrypoint must reload nginx when the TLS leaf mtime changes (no Docker socket)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "admin-ui/docker-entrypoint.sh"


def test_admin_ui_entrypoint_watches_cert_mtime_and_reloads():
    text = ENTRY.read_text(encoding="utf-8")
    assert "nginx -s reload" in text
    # A background loop (or similar) must compare mtime — not a one-shot reload at start only.
    assert "mtime" in text.lower() or "stat " in text or "while " in text
    assert "ADMIN_UI_CERT_PATH" in text or "admin-ui.crt" in text

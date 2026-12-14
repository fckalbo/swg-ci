"""W2-D fix round 1: every locale has the new activity.why keys (no English copy)."""

from __future__ import annotations

import json
from pathlib import Path

NEW_KEYS = ("connectPolicy", "portRefused", "degraded", "l2Cache")
LOCALES = ("fr-FR", "ar-SA", "de-DE", "es-ES", "ja-JP", "pt-BR", "zh-Hans")
ROOT = Path(__file__).resolve().parents[2] / "admin-ui" / "src" / "i18n" / "locales"


def test_all_locales_have_new_why_keys_with_real_translations():
    en = json.loads((ROOT / "en-US" / "investigate.json").read_text(encoding="utf-8"))
    en_why = (en.get("activity") or {}).get("why") or {}
    missing = []
    copied = []
    for loc in LOCALES:
        data = json.loads((ROOT / loc / "investigate.json").read_text(encoding="utf-8"))
        why = (data.get("activity") or {}).get("why") or {}
        for key in NEW_KEYS:
            val = why.get(key)
            if not val:
                missing.append(f"{loc}:{key}")
                continue
            if val == en_why.get(key):
                copied.append(f"{loc}:{key}")
    assert missing == [], "missing translations: " + ", ".join(missing)
    assert copied == [], "English copied: " + ", ".join(copied)

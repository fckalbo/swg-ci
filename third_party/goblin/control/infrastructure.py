"""Pinned infrastructure images (from catalog/images.json infrastructure section)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")


def load_infrastructure(catalog_path: Path) -> dict[str, Any]:
    raw = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
    infra = raw.get("infrastructure")
    if not isinstance(infra, dict):
        return {}
    return dict(infra)


def image_ref(catalog_path: Path, name: str) -> str:
    infra = load_infrastructure(catalog_path)
    item = infra.get(name)
    if not isinstance(item, dict):
        raise ValueError(f"catalog missing infrastructure.{name}")
    digest = str(item.get("digest") or "").strip()
    tag = str(item.get("tag") or "").strip()
    repo = str(item.get("repo") or "caddy").strip().removesuffix("/")
    if not _DIGEST.match(digest):
        raise ValueError(f"infrastructure.{name} digest invalid")
    short = repo.split("/")[-1] if "/" in repo else repo
    label = f"{short}:{tag}" if tag else short
    return f"{label}@{digest}"


def caddy_image(catalog_path: Path) -> str:
    return image_ref(catalog_path, "caddy")


def coturn_image(catalog_path: Path) -> str:
    return image_ref(catalog_path, "coturn")
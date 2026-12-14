"""Catalog reader. G2: firefox/brave/chrome. G3: optional tor-browser."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

G2_IMAGE_IDS = frozenset({"firefox", "brave", "chrome"})
G3_IMAGE_IDS = frozenset({"tor-browser"})
CATALOG_ORDER = ("firefox", "brave", "chrome", "tor-browser")

_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")


class CatalogError(ValueError):
    pass


def _valid_digest(value: object) -> bool:
    if value is None:
        return True
    s = str(value).strip()
    if not s:
        return True
    return _DIGEST_RE.match(s) is not None


def image_repo(image: dict[str, Any]) -> str:
    repo = str(image.get("repo") or "").strip()
    if repo:
        return repo
    ref = str(image.get("ref") or "").strip()
    if ref:
        return ref.split(":")[0]
    hub = str(image.get("hub_tag") or "").strip()
    if hub:
        return f"ghcr.io/m1k1o/neko/{hub.split(':')[-1]}"
    return ""


def image_pull_ref(image: dict[str, Any]) -> str:
    repo = image_repo(image)
    digest = image.get("digest")
    if digest and str(digest).strip():
        return f"{repo}@{digest}"
    return repo


def is_pinned(image: dict[str, Any]) -> bool:
    digest = image.get("digest")
    return bool(digest and str(digest).strip() and _DIGEST_RE.match(str(digest).strip()))


def load_catalog(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    images = raw.get("images")
    if not isinstance(images, list) or not images:
        raise CatalogError(f"catalog empty or invalid: {path}")
    by_id: dict[str, dict[str, Any]] = {}
    for img in images:
        iid = str(img.get("id") or "").strip()
        if not iid:
            continue
        if not _valid_digest(img.get("digest")):
            raise CatalogError(f"invalid digest for image {iid!r}")
        by_id[iid] = img
    default_id = str(raw.get("default_image_id") or "firefox")
    max_sessions = int(raw.get("max_sessions") or 100)
    return {"default_image_id": default_id, "max_sessions": max_sessions, "by_id": by_id}


def allowed_ids(*, enable_tor: bool) -> frozenset[str]:
    if enable_tor:
        return G2_IMAGE_IDS | G3_IMAGE_IDS
    return G2_IMAGE_IDS


def public_images(
    catalog: dict[str, Any],
    *,
    enable_tor: bool = False,
    require_digest: bool = True,
) -> list[dict[str, Any]]:
    allowed = allowed_ids(enable_tor=enable_tor)
    out: list[dict[str, Any]] = []
    for iid in CATALOG_ORDER:
        if iid not in allowed:
            continue
        img = catalog["by_id"].get(iid)
        if not img:
            continue
        pinned = is_pinned(img)
        if require_digest and not pinned:
            continue
        out.append(
            {
                "id": iid,
                "label": img.get("label") or iid,
                "off_path": bool(img.get("off_path")),
                "ram_class": img.get("ram_class") or "firefox",
                "digest": img.get("digest"),
                "repo": image_repo(img),
                "ref": img.get("ref"),
            }
        )
    return out


def resolve_image(
    catalog: dict[str, Any],
    image_id: str | None,
    *,
    enable_tor: bool = False,
    require_digest: bool = True,
) -> dict[str, Any]:
    iid = (image_id or catalog["default_image_id"] or "firefox").strip()
    allowed = allowed_ids(enable_tor=enable_tor)
    if iid not in allowed:
        raise CatalogError(f"image_id {iid!r} is not enabled")
    img = catalog["by_id"].get(iid)
    if not img:
        raise CatalogError(f"unknown image_id {iid!r}")
    if require_digest and not is_pinned(img):
        raise CatalogError("image is not pinned")
    return img
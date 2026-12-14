"""Tiny allowlist. Not an app store — Edge/Chrome/Firefox/Brave only."""

from __future__ import annotations

from dataclasses import dataclass


ALLOWED_BROWSER_IDS = frozenset({"edge", "chrome", "firefox", "brave"})


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    label: str
    deployable: bool
    upload_only: bool
    official_url: str
    notes: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "label": self.label,
            "deployable": self.deployable,
            "upload_only": self.upload_only,
            "official_url": self.official_url,
            "notes": self.notes,
        }


CATALOG: tuple[CatalogEntry, ...] = (
    CatalogEntry(
        id="edge",
        label="Microsoft Edge",
        deployable=False,
        upload_only=True,
        official_url="",
        notes="Ships with Windows 11. Inventory and policy only.",
    ),
    CatalogEntry(
        id="chrome",
        label="Google Chrome Enterprise",
        deployable=True,
        upload_only=False,
        official_url="https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi",
        notes="Official enterprise MSI. Fetch or upload; SHA-256 stored before deploy.",
    ),
    CatalogEntry(
        id="firefox",
        label="Mozilla Firefox ESR",
        deployable=True,
        upload_only=False,
        official_url="https://download.mozilla.org/?product=firefox-esr-msi-latest-ssl&os=win64&lang=en-US",
        notes="Official ESR win64 MSI. Fetch or upload; SHA-256 stored before deploy.",
    ),
    CatalogEntry(
        id="brave",
        label="Brave",
        deployable=True,
        upload_only=True,
        official_url="",
        notes="Upload-only in v1. No automatic vendor fetch.",
    ),
)


def get_entry(browser_id: str) -> CatalogEntry:
    key = (browser_id or "").strip().lower()
    for entry in CATALOG:
        if entry.id == key:
            return entry
    raise KeyError(f"unknown browser id: {browser_id}")


def catalog_public() -> list[dict[str, object]]:
    return [e.to_dict() for e in CATALOG]

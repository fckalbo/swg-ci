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
    # W7 row 14: the vendor's amd64 .deb for Linux PCs; empty = upload-only on Linux (CTO Q5).
    official_deb_url: str = ""
    # Debian package names the .deb of this item may carry (the agent checks the same,
    # pilot-connector/internal/engine/software/deb_linux.go debPackages).
    deb_packages: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "label": self.label,
            "deployable": self.deployable,
            "upload_only": self.upload_only,
            "official_url": self.official_url,
            "notes": self.notes,
            "official_deb_url": self.official_deb_url,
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
        official_deb_url="https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb",
        deb_packages=("google-chrome-stable",),
    ),
    CatalogEntry(
        id="firefox",
        label="Mozilla Firefox ESR",
        deployable=True,
        upload_only=False,
        official_url="https://download.mozilla.org/?product=firefox-esr-msi-latest-ssl&os=win64&lang=en-US",
        notes="Official ESR win64 MSI. Fetch or upload; SHA-256 stored before deploy.",
        deb_packages=("firefox", "firefox-esr"),
    ),
    CatalogEntry(
        id="brave",
        label="Brave",
        deployable=True,
        upload_only=True,
        official_url="",
        notes="Upload-only in v1. No automatic vendor fetch.",
        deb_packages=("brave-browser",),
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

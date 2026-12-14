"""Official Google country apexes (https://www.google.com/supported_domains)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).resolve().parent / "data" / "google_supported_domains.txt"


@lru_cache(maxsize=1)
def official_google_apexes() -> frozenset[str]:
    """Registrable Google apexes such as google.com, google.dz, google.co.uk."""
    if not _DATA.is_file():
        return frozenset({"google.com"})
    apexes: set[str] = {"google.com"}
    for line in _DATA.read_text(encoding="utf-8").splitlines():
        raw = line.split("#", 1)[0].strip().lower().lstrip(".").rstrip(".")
        if raw:
            apexes.add(raw)
    return frozenset(apexes)


def is_official_google_host(hostname: str) -> bool:
    """True for an official Google apex or any subdomain of one."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    for apex in official_google_apexes():
        if host == apex or host.endswith("." + apex):
            return True
    return False


def is_google_accounts_host(hostname: str) -> bool:
    """True for accounts.<official-google-apex> (SetSID / regional login)."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    for apex in official_google_apexes():
        accounts = "accounts." + apex
        if host == accounts or host.endswith("." + accounts):
            return True
    return False


def clear_google_domains_cache() -> None:
    official_google_apexes.cache_clear()

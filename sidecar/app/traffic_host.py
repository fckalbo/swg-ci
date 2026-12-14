"""Traffic console hostname helpers (CONNECT CDN/subdomain noise)."""

from __future__ import annotations

from urllib.parse import urlparse


def destination_host_from_url(url: str) -> str:
    """Lowercase hostname from a logged URL (strip port)."""
    try:
        netloc = urlparse(url or "").netloc or ""
        return netloc.split(":")[0].lower().strip()
    except Exception:
        return ""


def is_subdomain_connect_noise(host_or_url: str) -> bool:
    """True for CDN/asset subdomains; keep apex (example.com) and www.example.com."""
    host = destination_host_from_url(host_or_url) if "://" in (host_or_url or "") else (host_or_url or "")
    host = host.lower().split(":")[0].strip().strip(".")
    if not host or host in ("localhost",):
        return False
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return False
    if len(labels) == 3 and labels[0] == "www":
        return False
    return True

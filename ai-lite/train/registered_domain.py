"""eTLD+1 (registrable domain) used for leakage-free splits.

A compact public-suffix table is vendored so tests do not hit the network
and we never look in secret folders for a PSL cache.
"""
from __future__ import annotations

from urllib.parse import urlsplit

# Public suffixes that would be *wrong* if we always took the last two labels.
# Includes ccSLDs and hosting platforms used by phishing kits.
_MULTI_SUFFIXES = frozenset(
    {
        "ac.uk",
        "co.uk",
        "gov.uk",
        "ltd.uk",
        "me.uk",
        "net.uk",
        "nhs.uk",
        "org.uk",
        "plc.uk",
        "sch.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "asn.au",
        "id.au",
        "co.jp",
        "or.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "com.br",
        "net.br",
        "org.br",
        "com.tr",
        "com.mx",
        "com.ar",
        "com.sg",
        "com.tw",
        "com.hk",
        "com.my",
        "com.vn",
        "com.ph",
        "com.pk",
        "com.ng",
        "com.sa",
        "com.eg",
        "com.pe",
        "com.bd",
        "com.ua",
        "co.za",
        "co.in",
        "co.kr",
        "co.nz",
        "co.id",
        "co.il",
        "co.th",
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "github.io",
        "gitlab.io",
        "herokuapp.com",
        "azurewebsites.net",
        "cloudfront.net",
        "s3.amazonaws.com",
        "blob.core.windows.net",
        "web.app",
        "firebaseapp.com",
        "appspot.com",
        "pages.dev",
        "workers.dev",
        "vercel.app",
        "netlify.app",
        "netlify.com",
        "framer.app",
        "webflow.io",
        "blogspot.com",
        "wordpress.com",
        "weebly.com",
        "wixsite.com",
        "square.site",
        "myshopify.com",
        "ngrok.io",
        "trycloudflare.com",
        "duckdns.org",
        "hopto.org",
        "zapto.org",
        "servehttp.com",
        "ddns.net",
        "github.io",
    }
)


def host_from_url(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    host = urlsplit(text).hostname or ""
    return host.lower().rstrip(".")


def registered_domain(host_or_url: str) -> str:
    """Registrable domain (eTLD+1). IPs and empty hosts are returned as-is."""
    raw = (host_or_url or "").strip()
    if not raw:
        return ""
    host = raw
    if "/" in raw or "://" in raw or raw.startswith("www."):
        extracted = host_from_url(raw if "://" in raw or "/" in raw else "http://" + raw)
        host = extracted or host
    host = host.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return ""
    # IPv4 / IPv6
    if host.replace(".", "").isdigit() or ":" in host or host.startswith("["):
        return host
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 1:
        return host
    for n in range(min(4, len(labels) - 1), 1, -1):
        suffix = ".".join(labels[-n:])
        if suffix in _MULTI_SUFFIXES:
            take = n + 1
            return ".".join(labels[-take:])
    return ".".join(labels[-2:])

"""Canonical URL form so a classifier cannot learn writing style.

Sidecar copy of ai-lite/train/url_normalize.py (do not import ai-lite.train at runtime)."""
from __future__ import annotations

from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _decode_unreserved(segment: str) -> str:
    """Percent-decode only unreserved octets so encoding style cannot leak."""
    out: list[str] = []
    i = 0
    s = segment or ""
    while i < len(s):
        if s[i] == "%" and i + 2 < len(s):
            hx = s[i + 1 : i + 3]
            try:
                b = int(hx, 16)
            except ValueError:
                out.append(s[i])
                i += 1
                continue
            ch = chr(b)
            if ch in _UNRESERVED:
                out.append(ch)
                i += 3
                continue
        out.append(s[i])
        i += 1
    return "".join(out)


def _canon_host(host: str) -> str:
    host = (host or "").strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        return host
    # Strip a single leading www. (style, not identity).
    if host.startswith("www."):
        host = host[4:]
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        pass
    return host


def _canon_path(path: str) -> str:
    path = _decode_unreserved(path or "")
    if not path:
        return "/"
    # Collapse duplicate slashes except leading.
    while "//" in path:
        path = path.replace("//", "/")
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return path.lower() or "/"


def _canon_query(query: str) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    norm = []
    for k, v in pairs:
        nk = unquote(k).lower()
        nv = unquote(v)
        norm.append((nk, nv))
    norm.sort()
    return urlencode(norm, quote_via=quote, safe="-._~")


def canonicalize_url(raw: str) -> str:
    """Return a style-invariant URL used as the URL-model input.

    Scheme is always ``https``, ``www.`` is stripped, default ports dropped,
    host/path lowercased, query keys sorted, fragment dropped.
    """
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    host = parts.hostname or ""
    if not host:
        # urlsplit treats some hosts as path when scheme-less garbage is passed.
        host = _canon_host(parts.path.split("/")[0])
        path = "/"
        query = ""
    else:
        host = _canon_host(host)
        path = _canon_path(parts.path)
        query = _canon_query(parts.query)
    if not host:
        return ""
    try:
        return urlunsplit(("https", host, path, query, ""))
    except ValueError:
        return ""


def url_model_text(raw: str) -> str:
    """Token string for the URL classifier: host + path + query, no scheme."""
    canon = canonicalize_url(raw)
    if not canon:
        return ""
    parts = urlsplit(canon)
    text = parts.netloc + parts.path
    if parts.query:
        text += "?" + parts.query
    return text


def style_variants(raw: str) -> list[tuple[str, str]]:
    """Writing-style variants used only at evaluation (never as extra train labels)."""
    canon = canonicalize_url(raw)
    if not canon:
        return []
    parts = urlsplit(canon)
    host = parts.hostname or ""
    path = parts.path or "/"
    query = ("?" + parts.query) if parts.query else ""
    variants = [
        ("canonical", canon),
        ("http", f"http://{host}{path}{query}"),
        ("https_www", f"https://www.{host}{path}{query}"),
        ("trailing_slash", f"https://{host}{path.rstrip('/')}/{query}"),
        ("host_upper", f"https://{host.upper()}{path}{query}"),
        ("default_port", f"https://{host}:443{path}{query}"),
        (
            "pct_unreserved",
            f"https://{host}{path.replace('e', '%65', 1)}{query}" if "e" in path else f"https://{host}{path}{query}",
        ),
    ]
    # Dedup while keeping names.
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for name, val in variants:
        if val not in seen:
            seen.add(val)
            out.append((name, val))
    return out

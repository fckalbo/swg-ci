"""Choose the block page language from the request's ``Accept-Language`` (W2-PF4).

The Wasm filter makes the same choice for the page it answers with on its own
(``my-wasm-filter/src/block_page.rs``); ``sidecar/tests/fixtures/accept_language_vectors.json`` pins
both. The rules:

- the header is cut to printable ASCII, trimmed, and cut to 256 characters;
- items are ``tag[;q=value]``; an item with a malformed ``q`` (RFC 9110: ``0``-``1``, three decimals at
  most), ``q=0``, an empty tag or ``*`` is skipped;
- the highest ``q`` wins, ties in header order;
- a tag matches a console locale exactly (case-insensitive), else by its primary subtag (``fr-CA`` ->
  ``fr-FR``, ``zh-CN`` -> ``zh-Hans``); the first tag that matches decides; none -> ``en-US``.
"""

from __future__ import annotations

MAX_ACCEPT_LANGUAGE = 256
DEFAULT_LOCALE = "en-US"

# primary subtag -> console locale (the eight of ``LOCALE_CODES``).
_PRIMARY: tuple[tuple[str, str], ...] = (
    ("en", "en-US"),
    ("ar", "ar-SA"),
    ("fr", "fr-FR"),
    ("de", "de-DE"),
    ("es", "es-ES"),
    ("pt", "pt-BR"),
    ("ja", "ja-JP"),
    ("zh", "zh-Hans"),
)


def clean_accept_language(raw: object) -> str:
    """Printable ASCII only, trimmed, at most 256 characters."""
    if not isinstance(raw, str):
        return ""
    kept = "".join(c for c in raw if " " <= c <= "~").strip()
    return kept[:MAX_ACCEPT_LANGUAGE]


def _parse_q(value: str) -> int | None:
    """Thousandths for a well-formed ``q`` value, else None."""
    whole, _, frac = value.partition(".")
    if len(frac) > 3 or not all("0" <= c <= "9" for c in frac):
        return None
    thousandths = int((frac + "000")[:3])
    if whole == "0":
        return thousandths
    if whole == "1" and thousandths == 0:
        return 1000
    return None


def _locale_for_tag(tag: str) -> str | None:
    t = tag.lower()
    for _, code in _PRIMARY:
        if t == code.lower():
            return code
    primary = t.split("-", 1)[0]
    for prefix, code in _PRIMARY:
        if primary == prefix:
            return code
    return None


def pick_locale(accept_language: object) -> str:
    """The console locale for this ``Accept-Language`` value (``en-US`` when nothing matches)."""
    items: list[tuple[int, int, str]] = []
    for index, item in enumerate(clean_accept_language(accept_language).split(",")):
        parts = item.split(";")
        tag = parts[0].strip()
        if not tag or tag == "*":
            continue
        q: int | None = 1000
        for param in parts[1:]:
            p = param.strip()
            if p[:2].lower() == "q=":
                q = _parse_q(p[2:].strip())
        if not q:
            continue
        items.append((-q, index, tag))
    for _, _, tag in sorted(items):
        code = _locale_for_tag(tag)
        if code:
            return code
    return DEFAULT_LOCALE

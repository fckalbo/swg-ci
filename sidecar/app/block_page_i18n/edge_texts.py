"""The texts the Wasm filter answers with when it cannot get the block page from the sidecar (W2-PF4).

They travel in the plugin configuration (``block_texts``): the filter needs them precisely when the
sidecar does not answer. No form and no appeal link go with them, so nothing in them mentions one.
"""

from __future__ import annotations

from .strings import BLOCK_PAGE_STRINGS, LOCALE_CODES


def edge_block_texts() -> list[dict[str, str]]:
    """One entry per console locale, in ``LOCALE_CODES`` order."""
    out: list[dict[str, str]] = []
    for code in LOCALE_CODES:
        s = BLOCK_PAGE_STRINGS[code]
        out.append(
            {
                "locale": code,
                "lang": s["lang"],
                "dir": s["dir"],
                "title": s["title"],
                "blocked": s["blocked"],
                "contact": s["contact_line"].replace("{contact}", s["contact_default"]),
                "unavailable_title": s["unavailable_title"],
                "unavailable": s["unavailable"],
            }
        )
    return out

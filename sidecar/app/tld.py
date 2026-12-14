"""Offline public-suffix lookups.

``tldextract.extract`` downloads the public suffix list on first use, synchronously,
with network timeouts and retries. On an appliance without internet that stalled the
sidecar's event loop at startup and Redis calls timed out (review item D6). The
appliance uses the snapshot bundled with tldextract and never fetches.
"""

from __future__ import annotations

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def extract(host: str):
    """Same result type as ``tldextract.extract``; never touches the network."""
    return _EXTRACT(host)

"""Process-wide rotation lock shared by HTTP handlers and the tick loop."""

from __future__ import annotations

import threading

# One lock for leaf rotate, CA stage/confirm, and scheduled renew.
ROTATE_LOCK = threading.Lock()

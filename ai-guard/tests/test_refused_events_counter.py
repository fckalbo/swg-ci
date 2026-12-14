"""W3-S1 F-138: Prometheus counter for events the sidecar refused (4xx)."""

from __future__ import annotations

import http.client
import socket
import urllib.request

from _support import CARD_BODY, POL, FakeSidecar, meta

from ai_guard.events import EventSink
from ai_guard.limits import Limits
from ai_guard.pipeline import check_request
from ai_guard.sidecar_client import SidecarClient
from ai_guard.server import GuardServer

TOKEN = "t" * 40
EVENTS = "/internal/ai-guard/events"


class _StaticPolicy:
    def current(self):
        return POL

    @property
    def has_policy(self) -> bool:
        return True


class _NullSink:
    def add(self, *a, **k):
        return None

    def start(self):
        return None

    def close(self):
        return None

    def flush(self):
        return None


def _counter_value(counter) -> float:
    if hasattr(counter, "_value"):
        try:
            return float(counter._value.get())
        except Exception:
            return float(getattr(counter, "get", lambda: 0)())
    if callable(getattr(counter, "get", None)):
        return float(counter.get())
    return float(counter)


def test_refused_events_increment_prometheus_counter():
    from ai_guard import events as events_mod

    counter = getattr(events_mod, "EVENTS_REFUSED_TOTAL", None) or getattr(
        events_mod, "ai_guard_events_refused_total", None
    )
    assert counter is not None, "events module must expose a Prometheus refused counter"

    sidecar = FakeSidecar()
    sidecar.status[EVENTS] = 422
    sink = EventSink(SidecarClient(sidecar.url, TOKEN))
    before = _counter_value(counter)
    sink.add(meta(), check_request(meta(), CARD_BODY, True, POL, Limits()))
    sink.flush()
    assert sink.rejected >= 1
    assert _counter_value(counter) >= before + 1
    sink.close()
    sidecar.close()


def test_refused_counter_format_prometheus_text():
    from ai_guard import events as events_mod

    counter = events_mod.EVENTS_REFUSED_TOTAL
    text = counter.format_prometheus()
    assert "ai_guard_events_refused_total" in text
    assert "# TYPE ai_guard_events_refused_total counter" in text


async def test_guard_server_exposes_refused_counter_on_metrics_path():
    """F-138 P2: format_prometheus must be reachable on the AI Guard metrics exposition path.

    F-351: AF_UNIX paths are ~107 bytes. Do not use pytest tmp_path (deep basetemp under
    team/tmp/... makes guard-0.sock + guard-0-metrics.sock fail). Bind under a short /tmp dir.
    """
    import shutil
    import tempfile
    from pathlib import Path

    from ai_guard import events as events_mod

    base = Path(tempfile.mkdtemp(prefix="ag-", dir="/tmp"))
    sock = base / "guard-0.sock"
    # Sibling metrics socket is longer; keep both well under the AF_UNIX limit.
    assert len(str(sock).encode()) < 90, sock
    srv = GuardServer(str(sock), policy_store=_StaticPolicy(), sink=_NullSink(), limits=Limits())
    await srv.start()
    try:
        metrics_url = getattr(srv, "metrics_url", None)
        assert metrics_url, "GuardServer must expose a metrics scrape URL/path after start"
        events_mod.EVENTS_REFUSED_TOTAL.inc(3)
        # HTTP over TCP loopback or unix — support both.
        if str(metrics_url).startswith("unix:"):
            path = str(metrics_url).removeprefix("unix:")

            class UnixHTTPConnection(http.client.HTTPConnection):
                def __init__(self, path: str):
                    super().__init__("localhost")
                    self._unix_path = path

                def connect(self):
                    self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.sock.connect(self._unix_path)

            conn = UnixHTTPConnection(path)
            conn.request("GET", "/metrics")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            assert resp.status == 200, body
            conn.close()
        else:
            with urllib.request.urlopen(metrics_url.rstrip("/") + "/metrics", timeout=2) as resp:
                body = resp.read().decode("utf-8")
                assert resp.status == 200
        assert "ai_guard_events_refused_total" in body
        assert "# TYPE ai_guard_events_refused_total counter" in body
    finally:
        await srv.stop(None)
        shutil.rmtree(base, ignore_errors=True)

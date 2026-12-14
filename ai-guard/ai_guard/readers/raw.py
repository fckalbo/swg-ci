"""Raw scan: printable runs found in arbitrary bytes."""
from ..limits import Limits
from .types import ReadResult

_MIN_RUN = 8


def _printable(ch: str) -> bool:
    return ch in "\t\n" or (ch != "�" and ch.isprintable())


def read_raw(body: bytes, app: str, limits: Limits) -> ReadResult:
    text = body.decode("utf-8", errors="replace")
    runs: list[str] = []
    start = None
    for i, ch in enumerate(text):
        if _printable(ch):
            if start is None:
                start = i
            continue
        if start is not None:
            _add(runs, text[start:i])
            start = None
        if len(runs) >= limits.json_max_nodes:
            break
    if start is not None and len(runs) < limits.json_max_nodes:
        _add(runs, text[start:])
    del runs[limits.json_max_nodes:]
    texts = tuple(runs) + (("".join(runs),) if runs else ())
    return ReadResult(app=app, level="raw", texts=texts, uploads_skipped=0, reader_version="raw-1",
                      joined=(len(runs),) if runs else ())


def _add(runs: list[str], run: str) -> None:
    if len(run) >= _MIN_RUN and run.strip():
        runs.append(run)

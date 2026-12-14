"""Dev Proxy–compatible mock file loader for lab Graph HTTP (no real tenant).

Works two ways:
1. In-process FixtureTransport (default for SAAS_POSTURE_GRAPH_MODE=fixture).
2. Same JSON file can be passed to Dev Proxy: ``devproxy --mocks-file …``.

Honesty: fixture/Dev Proxy is an HTTP harness — not live M365, not full SaaS API CASB.
Product demos still prefer Admin → Enable lab sim.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_DEFAULT_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "posture-graph-mocks.json"


def default_fixture_path() -> Path:
    from .. import config

    raw = (getattr(config, "SAAS_POSTURE_GRAPH_FIXTURE", None) or "").strip()
    if raw:
        return Path(raw)
    return _DEFAULT_FIXTURE


def _url_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Dev Proxy uses * wildcards in mock request URLs."""
    # Escape then restore * as .*
    parts = pattern.split("*")
    esc = r".*".join(re.escape(p) for p in parts)
    return re.compile("^" + esc + "$", re.IGNORECASE)


@dataclass
class _MockResp:
    status_code: int
    headers: dict[str, str]
    content: bytes
    _json: Any | None = None

    def json(self) -> Any:
        if self._json is not None:
            return self._json
        if not self.content:
            return None
        return json.loads(self.content.decode("utf-8"))


def _normalize_headers(raw: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(raw, list):
        for h in raw:
            if isinstance(h, dict) and h.get("name"):
                out[str(h["name"])] = str(h.get("value") or "")
    elif isinstance(raw, dict):
        out = {str(k): str(v) for k, v in raw.items()}
    return out


def _body_to_content(body: Any, headers: dict[str, str]) -> tuple[bytes, Any | None]:
    if body is None:
        return b"", None
    if isinstance(body, (dict, list)):
        raw = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
        return raw, body
    if isinstance(body, str):
        # Dev Proxy may store binary-ish as unicode escapes already decoded by json.load
        return body.encode("utf-8"), None
    if isinstance(body, (bytes, bytearray)):
        return bytes(body), None
    return str(body).encode("utf-8"), None


class FixtureTransport:
    """Match method+URL against Dev Proxy mocksfile and return Response-like objects."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_fixture_path()
        self._rules: list[tuple[str, re.Pattern[str], dict[str, Any]]] = []
        self._load()

    def _load(self) -> None:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        mocks = data.get("mocks") if isinstance(data, dict) else data
        if not isinstance(mocks, list):
            raise ValueError(f"invalid mocks file: {self.path}")
        self._rules.clear()
        for m in mocks:
            if not isinstance(m, dict):
                continue
            req = m.get("request") or {}
            method = str(req.get("method") or "GET").upper()
            url = str(req.get("url") or "")
            if not url:
                continue
            self._rules.append((method, _url_pattern_to_regex(url), m.get("response") or {}))

    async def __call__(self, method: str, url: str, **_kw: Any) -> _MockResp:
        mth = (method or "GET").upper()
        bare = url.split("?", 1)[0]
        for rm, pat, resp in self._rules:
            if rm != mth:
                continue
            if not (pat.match(url) or pat.match(bare)):
                continue
            status = int(resp.get("statusCode") or resp.get("status_code") or 200)
            headers = _normalize_headers(resp.get("headers"))
            content, parsed = _body_to_content(resp.get("body"), headers)
            return _MockResp(status_code=status, headers=headers, content=content, _json=parsed)
        return _MockResp(
            status_code=404,
            headers={"Content-Type": "application/json"},
            content=b'{"error":{"code":"fixture_miss","message":"no mock matched"}}',
            _json={"error": {"code": "fixture_miss"}},
        )


def make_fixture_transport(path: Path | None = None) -> FixtureTransport:
    return FixtureTransport(path=path)

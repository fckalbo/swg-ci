"""JSON-line RPC over a Unix socket."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass
class RpcError(Exception):
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"ok": False, "error": self.code, "detail": self.message}


def dumps_response(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")


def loads_request(line: bytes) -> dict[str, Any]:
    try:
        data = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RpcError("bad_json", str(exc)) from exc
    if not isinstance(data, dict):
        raise RpcError("bad_request", "expected object")
    verb = str(data.get("verb") or "").strip()
    if not verb:
        raise RpcError("bad_request", "verb required")
    return data
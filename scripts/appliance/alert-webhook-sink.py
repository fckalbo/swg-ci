#!/usr/bin/env python3
"""Minimal Alertmanager webhook sink: append JSON alerts to a JSONL file."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

DELIVERY_DIR = Path(os.environ.get("ALERT_DELIVERY_DIR", "/var/log/swg-alerts"))
OUT_FILE = DELIVERY_DIR / "alertmanager.jsonl"
PORT = int(os.environ.get("ALERT_WEBHOOK_PORT", "9098"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        pass

    def do_GET(self) -> None:
        if self.path in ("/healthz", "/health", "/"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        if self.path not in ("/alerts", "/alerts/", "/"):
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            payload = {"raw": body.decode("utf-8", errors="replace")}
        record = {
            "received_at": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        DELIVERY_DIR.mkdir(parents=True, exist_ok=True)
        with OUT_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")


def main() -> None:
    server = HTTPServer(("0.0.0.0", PORT), Handler)
    print(f"alert-webhook-sink listening on :{PORT}, writing {OUT_FILE}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

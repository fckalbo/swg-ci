"""AI guard e2e fake websites: ai.test, closed.test and other.test in one process.

HTTPS :443 (certificate from the throwaway "public" CA Envoy trusts), plain HTTP :80, and a
control port :8081 the client reads. Every request that reaches a site is recorded: host,
method, path, every header name and value as received, body length and sha256 (the body
itself when small), and whether it came with Content-Length or chunked. GET with
"Upgrade: websocket" answers 101 and echoes one text frame.

  GET :8081/seen?id=<x-e2e-id>   records carrying that id (with small bodies)
  GET :8081/all                  every record, without bodies
"""
import base64
import hashlib
import json
import socket
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
KEEP_BODY = 16384
RECORDS = []
LOCK = threading.Lock()


class Server(ThreadingHTTPServer):
    """No Nagle: a fake must not add its own 40 ms (delayed ACK) to what check 17 measures."""
    daemon_threads = True

    def get_request(self):
        conn, addr = super().get_request()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return conn, addr


def _read_chunked(rfile):
    out = []
    while True:
        line = rfile.readline(65537)
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            while rfile.readline(65537) not in (b"\r\n", b"\n", b""):
                pass                                   # trailers
            return b"".join(out)
        out.append(rfile.read(size))
        rfile.readline(3)


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    scheme = "https"

    def _record(self, body, **extra):
        rec = {
            "scheme": self.scheme,
            "host": (self.headers.get("host") or "").lower(),
            "method": self.command,
            "path": self.path,
            "headers": [[k, v] for k, v in self.headers.items()],
            "id": self.headers.get("x-e2e-id", ""),
            "len": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "content_length": self.headers.get("content-length"),
            "transfer_encoding": self.headers.get("transfer-encoding"),
            **extra,
        }
        if len(body) <= KEEP_BODY:
            rec["body_b64"] = base64.b64encode(body).decode()
        with LOCK:
            RECORDS.append(rec)
        return rec

    def _websocket(self):
        key = self.headers.get("sec-websocket-key", "")
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        self._record(b"", websocket=True)
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        b1, b2 = self.rfile.read(2)
        n = b2 & 0x7F
        if n == 126:
            n = struct.unpack(">H", self.rfile.read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self.rfile.read(8))[0]
        mask = self.rfile.read(4) if b2 & 0x80 else b"\0\0\0\0"
        data = bytes(c ^ mask[i % 4] for i, c in enumerate(self.rfile.read(n)))
        self.wfile.write(bytes([0x81, len(data)]) + data)   # short text frame, unmasked (server side)
        self.wfile.flush()
        self.close_connection = True

    def _handle(self):
        if (self.headers.get("upgrade") or "").lower() == "websocket":
            return self._websocket()
        if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
            body = _read_chunked(self.rfile)
        else:
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
        rec = self._record(body)
        out = json.dumps({"ok": True, "site": rec["host"], "len": rec["len"], "sha256": rec["sha256"]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = _handle

    def log_message(self, *a):
        pass


class PlainSite(Site):
    scheme = "http"


class Control(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlsplit(self.path)
        with LOCK:
            recs = list(RECORDS)
        if u.path == "/seen":
            want = parse_qs(u.query).get("id", [""])[0]
            out = [r for r in recs if r["id"] == want]
        elif u.path == "/all":
            out = [{k: v for k, v in r.items() if k != "body_b64"} for r in recs]
        else:
            out = {"ok": True}
        body = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve(srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start()


import e2e_stub_dns  # noqa: E402  (mounted next to this file: /e2e_stub_dns.py)

e2e_stub_dns.start()   # Envoy's forward-proxy resolver for the .test names (F-001: never Docker DNS)
tls = Server(("0.0.0.0", 443), Site)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/site.crt", "/site.key")
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
serve(tls)
serve(Server(("0.0.0.0", 80), PlainSite))
Server(("0.0.0.0", 8081), Control).serve_forever()

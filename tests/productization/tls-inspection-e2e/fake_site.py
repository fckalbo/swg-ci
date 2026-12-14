"""E2E fake website (HTTPS): /hello and /headers (echo)."""
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        ctype = "text/plain"
        if self.path == "/headers":
            body = json.dumps(dict(self.headers)).encode()
        elif self.path in ("/bad.exe", "/good.exe"):
            body = (b"MZ E2E-EICAR-TEST " if self.path == "/bad.exe" else b"MZ clean ") * 64
            ctype = "application/octet-stream"
        else:
            body = b"hello from site"
        self.send_response(200)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.headers.get("transfer-encoding", "").lower() == "chunked":
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    break
                self.rfile.read(size + 2)
        else:
            self.rfile.read(int(self.headers.get("content-length") or 0))
        body = b"upload received"
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


import e2e_stub_dns  # noqa: E402  (mounted next to this file: /e2e_stub_dns.py)

e2e_stub_dns.start()   # Envoy's forward-proxy resolver for the .test names (F-001: never Docker DNS)
srv = ThreadingHTTPServer(("0.0.0.0", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/site.crt", "/site.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()

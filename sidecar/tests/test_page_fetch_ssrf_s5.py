"""S-5: page fetch resolves once and connects to the validated peer IP (SSRF TOCTOU)."""

from __future__ import annotations

import asyncio
import socket
import ssl
from contextlib import asynccontextmanager
from unittest.mock import patch

import httpx
import pytest

from sidecar.app import classifier as clf
from sidecar.app import classifier_ml as ml
from sidecar.app import classifier_utils as cu
from sidecar.app import config as config_mod


class _Resp:
    def __init__(self, status: int, body: bytes = b"", location: str | None = None):
        self.status_code = status
        self.headers = {"location": location} if location else {}
        self._body = body

    async def aiter_bytes(self):
        yield self._body


class _Client:
    def __init__(self):
        self.requested: list[tuple[str, dict, dict]] = []

    @asynccontextmanager
    async def stream(self, method, url, timeout=None, follow_redirects=None, headers=None, extensions=None):
        self.requested.append((url, dict(headers or {}), dict(extensions or {})))
        yield _Resp(200, b"<html><body>pinned ok</body></html>")


@pytest.mark.asyncio
async def test_dns_rebinding_does_not_reach_private_peer(monkeypatch):
    """Second DNS answer is private; HTTP client must use only the first validated peer."""
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    public_ip = "93.184.216.34"
    private_ip = "10.0.0.8"
    resolutions = [public_ip, private_ip]
    real_ga = socket.getaddrinfo

    def flipping_getaddrinfo(host, port, *args, **kwargs):
        if host == "rebind.example":
            peer = resolutions.pop(0) if resolutions else private_ip
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (peer, port or 80))]
        return real_ga(host, port, *args, **kwargs)

    client = _Client()

    @asynccontextmanager
    async def _pin_ctx():
        yield client

    monkeypatch.setattr(ml, "_page_fetch_client_ctx", _pin_ctx)
    monkeypatch.setattr(clf, "build_pinned_page_fetch_request", cu.build_pinned_page_fetch_request)
    with patch("sidecar.app.classifier_utils.socket.getaddrinfo", flipping_getaddrinfo):
        text = await ml.fetch_page_text("http://rebind.example/page")
    assert "pinned ok" in text
    assert len(client.requested) == 1
    pinned_url, headers, _ext = client.requested[0]
    assert pinned_url.startswith(f"http://{public_ip}:")
    assert headers.get("Host") == "rebind.example"
    assert private_ip not in pinned_url


@pytest.mark.asyncio
async def test_redirect_to_private_ip_is_blocked_before_second_fetch(monkeypatch):
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    client = _Client()

    @asynccontextmanager
    async def _pin_ctx():
        yield client

    monkeypatch.setattr(ml, "_page_fetch_client_ctx", _pin_ctx)

    @asynccontextmanager
    async def stream_redirect(self, method, url, **kwargs):
        self.requested.append((url, dict(kwargs.get("headers") or {}), dict(kwargs.get("extensions") or {})))
        if "public.example" in url or "93.184.216.34" in url:
            yield _Resp(302, location="http://10.0.0.9/private")
        else:
            yield _Resp(200, b"should not reach")

    client.stream = stream_redirect.__get__(client, _Client)

    monkeypatch.setattr(clf, "build_pinned_page_fetch_request", cu.build_pinned_page_fetch_request)
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        side_effect=lambda host, port, *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))
        ]
        if host == "public.example"
        else (_ for _ in ()).throw(socket.gaierror("blocked")),
    ):
        assert await ml.fetch_page_text("http://public.example/") == ""
    assert len(client.requested) == 1


def test_build_pinned_https_includes_sni_and_host():
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    ):
        pinned = cu.build_pinned_page_fetch_request("https://tls.example/robots.txt")
    assert pinned is not None
    req_url, headers, extensions = pinned
    assert req_url == "https://93.184.216.34:443/robots.txt"
    assert headers["Host"] == "tls.example"
    assert extensions.get("sni_hostname") == "tls.example"


@pytest.mark.asyncio
async def test_https_pinned_fetch_with_local_cert(monkeypatch, tmp_path):
    """Connect to loopback via pinned IP with SNI + Host matching a local test certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime as dt

    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    host = "s5-pin.test"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    body = b"<html><body>tls pinned body</body></html>"

    async def handle(reader, writer):
        try:
            await reader.read(65536)
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    server = await asyncio.start_server(handle, host="127.0.0.1", port=0, ssl=ssl_ctx)
    port = server.sockets[0].getsockname()[1]

    real_blocked = cu._ip_is_ssrf_blocked

    def allow_localhost(ip):
        if str(ip) == "127.0.0.1":
            return False
        return real_blocked(ip)

    monkeypatch.setattr(cu, "_ip_is_ssrf_blocked", allow_localhost)
    @asynccontextmanager
    async def _tls_pin_ctx():
        pin = httpx.AsyncClient(
            verify=str(cert_file),
            limits=httpx.Limits(max_keepalive_connections=0),
            follow_redirects=False,
        )
        try:
            yield pin
        finally:
            await pin.aclose()

    monkeypatch.setattr(clf, "build_pinned_page_fetch_request", cu.build_pinned_page_fetch_request)
    monkeypatch.setattr(ml, "_page_fetch_client_ctx", _tls_pin_ctx)
    try:
        with patch(
            "sidecar.app.classifier_utils.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
        ):
            text = await ml.fetch_page_text(f"https://{host}:{port}/")
    finally:
        server.close()
        await server.wait_closed()

    assert "tls pinned body" in text


@pytest.mark.asyncio
async def test_two_hostnames_same_ip_use_separate_pin_clients(monkeypatch):
    """Each hop uses its own httpx client (no pooled TLS across hostnames)."""
    monkeypatch.setattr(config_mod, "CLASSIFY_FETCH_PAGE_TEXT", True)
    shared_ip = "93.184.216.34"
    client = _Client()
    client_epochs: list[int] = []

    @asynccontextmanager
    async def _pin_ctx():
        client_epochs.append(1)
        yield client

    monkeypatch.setattr(ml, "_page_fetch_client_ctx", _pin_ctx)
    monkeypatch.setattr(clf, "build_pinned_page_fetch_request", cu.build_pinned_page_fetch_request)
    with patch(
        "sidecar.app.classifier_utils.socket.getaddrinfo",
        side_effect=lambda host, port, *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (shared_ip, port or 80))
        ],
    ):
        assert "pinned ok" in await ml.fetch_page_text("http://alpha.example/")
        assert "pinned ok" in await ml.fetch_page_text("http://beta.example/")
    assert len(client_epochs) == 2
    hosts = {h["Host"] for _u, h, _e in client.requested}
    assert hosts == {"alpha.example", "beta.example"}

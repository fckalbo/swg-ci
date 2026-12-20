"""W5F-DIR: ldaps:// and StartTLS check the directory's certificate before the bind password goes out.

Before: every sidecar ldap3 connection was built without ``ldap3.Tls``, so ldaps:// and StartTLS took any
certificate (ldap3 2.9.1 ``Tls()`` defaults to ``validate=ssl.CERT_NONE``, core/tls.py:73) and the bind password
(for the F4 groups search base check possibly the STORED one) went to whoever answered.

A small LDAP server on 127.0.0.1 (StartTLS, bind, search, unbind; hand-encoded BER) presents certificates from
throwaway CAs made here. Trust is the system CA bundle: OpenSSL reads SSL_CERT_FILE / SSL_CERT_DIR, set to the
test CA only. Every directory read in the sidecar is driven: the ldap/test probe, the F4 groups search base check,
the AD computers list, and directory sync (OU browse, inventory, groups).
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from sidecar.app import admin_keycloak_ldap as ldap_mod
from sidecar.app.directory_sync import ldap_browse
from sidecar.app.ldap_connect import LDAP_TLS_UNVERIFIED_DETAIL
from sidecar.app.models import LdapTestRequest

BIND_DN = "CN=svc-amastan,OU=Service,DC=corp,DC=example"
USERS_DN = "OU=Staff,DC=corp,DC=example"
PW = "throwaway-test-password"
UNVERIFIED = "ldap_tls_unverified"

# --- throwaway PKI ------------------------------------------------------------------------------


def _name(cn: str):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn: str):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _leaf(ca, names: list, directory: Path, stem: str) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID

    ca_cert, ca_key = ca
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(stem))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crt, pem_key = directory / f"{stem}.crt", directory / f"{stem}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem_key.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(crt), str(pem_key)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    d = tmp_path_factory.mktemp("w5f-pki")
    trusted, other = _ca("w5f test directory CA"), _ca("w5f some other CA")
    (d / "ca.crt").write_bytes(trusted[0].public_bytes(serialization.Encoding.PEM))
    (d / "empty").mkdir()
    loopback = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    return {
        "ca": str(d / "ca.crt"),
        "empty_dir": str(d / "empty"),
        # names the URL host (127.0.0.1, localhost), issued by the trusted CA
        "good": _leaf(trusted, [loopback, x509.DNSName("localhost")], d, "good"),
        # issued by the trusted CA, but for another host
        "wrong_host": _leaf(trusted, [x509.DNSName("dc-other.corp.example")], d, "wrong-host"),
        # names the URL host, issued by a CA the appliance does not trust
        "untrusted_ca": _leaf(other, [loopback, x509.DNSName("localhost")], d, "untrusted-ca"),
    }


@pytest.fixture
def trusted(monkeypatch, pki):
    """The system CA bundle is the test CA only (OpenSSL default verify paths read these at load time)."""
    monkeypatch.setenv("SSL_CERT_FILE", pki["ca"])
    monkeypatch.setenv("SSL_CERT_DIR", pki["empty_dir"])


# --- a tiny LDAP server -------------------------------------------------------------------------

_BIND_REQ, _BIND_RESP, _SEARCH_REQ, _ENTRY, _DONE, _EXT_REQ, _EXT_RESP = 0x60, 0x61, 0x63, 0x64, 0x65, 0x77, 0x78
_STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"


def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        size = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        size = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + size + value


def _message(msg_id: int, op: bytes) -> bytes:
    return _tlv(0x30, _tlv(0x02, msg_id.to_bytes(msg_id.bit_length() // 8 + 1, "big")) + op)


def _success(tag: int, extra: bytes = b"") -> bytes:
    """LDAPResult: resultCode success, empty matchedDN and diagnosticMessage."""
    return _tlv(tag, _tlv(0x0A, b"\x00") + _tlv(0x04, b"") + _tlv(0x04, b"") + extra)


def _read_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("client closed")
        buf += chunk
    return buf


def _read_message(sock) -> tuple[int, int]:
    """(messageID, protocolOp tag) of one LDAPMessage; the rest (the bind password included) is dropped unread."""
    head = _read_exact(sock, 2)
    if head[0] != 0x30:
        raise ValueError("not an LDAPMessage")
    length = head[1]
    if length & 0x80:
        length = int.from_bytes(_read_exact(sock, length & 0x7F), "big")
    body = _read_exact(sock, length)
    id_len = body[1]
    return int.from_bytes(body[2 : 2 + id_len], "big"), body[2 + id_len]


class _Directory:
    """Answers StartTLS, bind, search and unbind; records which operations reached it, never their content."""

    def __init__(self, leaf: tuple[str, str] | None, *, ldaps: bool) -> None:
        self.ctx = None
        if leaf:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(*leaf)
        self.ldaps = ldaps
        self.events: list[str] = []
        self._stop = threading.Event()
        self._sock = socket.create_server(("127.0.0.1", 0))
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def url(self, host: str = "localhost") -> str:
        # A DNS name: ldap3 2.9.1 matches it on every Python. An IP host is matched only where ssl.match_hostname
        # exists (Python < 3.12); see test_an_ip_address_url_is_matched_only_where_the_runtime_can.
        return f"{'ldaps' if self.ldaps else 'ldap'}://{host}:{self.port}"

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                raw, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            raw.settimeout(5)
            conn = raw
            try:
                conn = self._talk(raw)
            except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError: the client refused the handshake
                self.events.append(f"closed:{type(exc).__name__}")
            finally:
                conn.close()
                raw.close()

    def _talk(self, sock):
        tls = False
        if self.ldaps:
            sock = self.ctx.wrap_socket(sock, server_side=True)
            tls = True
            self.events.append("tls")
        while True:
            try:
                msg_id, op = _read_message(sock)
            except (OSError, ValueError):
                return sock
            if op == _EXT_REQ:  # the only extended operation the sidecar sends is StartTLS
                self.events.append("starttls")
                sock.sendall(_message(msg_id, _success(_EXT_RESP, _tlv(0x8A, _STARTTLS_OID))))
                sock = self.ctx.wrap_socket(sock, server_side=True)
                tls = True
                self.events.append("tls")
            elif op == _BIND_REQ:
                self.events.append("bind" if tls else "bind_plaintext")
                sock.sendall(_message(msg_id, _success(_BIND_RESP)))
            elif op == _SEARCH_REQ:
                self.events.append("search")
                entry = _tlv(_ENTRY, _tlv(0x04, b"DC=corp,DC=example") + _tlv(0x30, b""))
                sock.sendall(_message(msg_id, entry) + _message(msg_id, _success(_DONE)))
            else:  # unbind
                return sock


@pytest.fixture
def served():
    started: list[_Directory] = []

    def _start(leaf, *, ldaps: bool) -> _Directory:
        d = _Directory(leaf, ldaps=ldaps)
        started.append(d)
        return d

    yield _start
    for d in started:
        d.close()


# --- every directory read in the sidecar --------------------------------------------------------


def _ldap_test(url: str, start_tls: bool) -> str:
    """POST /admin/identity/ldap/test."""
    req = LdapTestRequest(connection_url=url, bind_dn=BIND_DN, bind_password=PW, users_dn=USERS_DN,
                          use_start_tls=start_tls)
    out = ldap_mod._ldap_federation_test_sync(req)
    if out["ok"]:
        return "ok"
    detail = str(out["detail"])
    return UNVERIFIED if detail == LDAP_TLS_UNVERIFIED_DETAIL else detail  # the page shows the sentence


def _groups_dn_check(url: str, start_tls: bool) -> str:
    """F4: the custom groups search base read on Directory save (may use the stored bind password)."""
    out = ldap_mod._groups_dn_lookup_sync(connection_url=url, bind_dn=BIND_DN, bind_password=PW,
                                          use_start_tls=start_tls, groups_dn="OU=Groups,DC=corp,DC=example")
    return "ok" if out == "found" else out


def _raised(fn, **kw) -> str:
    try:
        fn(**kw)
    except Exception as exc:  # the name the caller sees
        return str(exc)
    return "ok"


def _computers(url: str, start_tls: bool) -> str:
    """GET /admin/directory/computers (live read)."""
    return _raised(ldap_mod._ldap_list_computers_sync, connection_url=url, bind_dn=BIND_DN, bind_password=PW,
                   users_dn=USERS_DN, use_start_tls=start_tls)


def _ou_browse(url: str, start_tls: bool) -> str:
    return _raised(ldap_browse.browse_ous_sync, connection_url=url, bind_dn=BIND_DN, bind_password=PW,
                   users_dn=USERS_DN, use_start_tls=start_tls)


def _inventory(url: str, start_tls: bool) -> str:
    return _raised(ldap_browse.list_inventory_sync, connection_url=url, bind_dn=BIND_DN, bind_password=PW,
                   use_start_tls=start_tls, selected_ou_dns=[USERS_DN], include_users=True,
                   include_computers=True, last_seen="t")


def _groups_sync(url: str, start_tls: bool) -> str:
    return _raised(ldap_browse.list_groups_sync, connection_url=url, bind_dn=BIND_DN, bind_password=PW,
                   use_start_tls=start_tls, selected_ou_dns=[USERS_DN], synced_at="t")


CALL_SITES = {
    "ldap_test": _ldap_test,
    "groups_dn_check": _groups_dn_check,
    "computers": _computers,
    "sync_ou_browse": _ou_browse,
    "sync_inventory": _inventory,
    "sync_groups": _groups_sync,
}
TRANSPORTS = ["ldaps", "starttls"]


# --- a real TLS server --------------------------------------------------------------------------


@pytest.mark.parametrize("leaf", ["wrong_host", "untrusted_ca"])
@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("site", CALL_SITES)
def test_a_certificate_that_does_not_verify_fails_before_the_bind(site, transport, leaf, pki, trusted, served):
    d = served(pki[leaf], ldaps=transport == "ldaps")
    assert CALL_SITES[site](d.url(), transport == "starttls") == UNVERIFIED
    # the bind (the password) never reached the server; no plaintext retry either
    assert "bind" not in d.events and "bind_plaintext" not in d.events
    assert len([e for e in d.events if e == "tls" or e.startswith("closed:")]) <= 1  # one attempt, no retry


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("site", CALL_SITES)
def test_a_verified_certificate_lets_the_bind_through_over_tls(site, transport, pki, trusted, served):
    d = served(pki["good"], ldaps=transport == "ldaps")
    assert CALL_SITES[site](d.url(), transport == "starttls") == "ok"
    assert "bind" in d.events and "bind_plaintext" not in d.events


@pytest.mark.parametrize("site", CALL_SITES)
def test_plain_ldap_without_starttls_is_unchanged(site, served):
    """No TLS asked for: binds as before (reported as plaintext by _tls_honesty_from_connection)."""
    d = served(None, ldaps=False)
    assert CALL_SITES[site](d.url(), False) == "ok"
    assert "bind_plaintext" in d.events and "tls" not in d.events


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_the_certificate_must_name_the_host_in_the_url(transport, pki, trusted, served):
    good = served(pki["good"], ldaps=transport == "ldaps")
    assert _ldap_test(good.url("localhost"), transport == "starttls") == "ok"
    other = served(pki["wrong_host"], ldaps=transport == "ldaps")
    assert _ldap_test(other.url("localhost"), transport == "starttls") == UNVERIFIED
    assert "bind" not in other.events


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_an_ip_address_url_is_matched_only_where_the_runtime_can(transport, pki, trusted, served):
    """ldap3 2.9.1 checks the URL host with ssl.match_hostname, which accepts an IP address SAN; Python 3.12 removed
    it and ldap3's fallback (utils/tls_backport.py) matches DNS names only. The sidecar image runs Python 3.11 today,
    so ldaps://<IP> works when the certificate lists that IP; on 3.12+ it is refused and the password is not sent."""
    d = served(pki["good"], ldaps=transport == "ldaps")  # the good leaf lists IP 127.0.0.1
    got = _ldap_test(d.url("127.0.0.1"), transport == "starttls")
    if hasattr(ssl, "match_hostname"):
        assert got == "ok" and "bind" in d.events
    else:
        assert got == UNVERIFIED and "bind" not in d.events


# --- what the routes say ------------------------------------------------------------------------


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_the_connection_test_says_why_in_words(transport, pki, trusted, served):
    """POST /admin/identity/ldap/test: the Directory page and the Setup wizard print ``detail`` as is."""
    d = served(pki["untrusted_ca"], ldaps=transport == "ldaps")
    req = LdapTestRequest(connection_url=d.url(), bind_dn=BIND_DN, bind_password=PW, users_dn=USERS_DN,
                          use_start_tls=transport == "starttls")
    out = ldap_mod._ldap_federation_test_sync(req)
    assert out == {"ok": False, "detail": LDAP_TLS_UNVERIFIED_DETAIL}
    assert UNVERIFIED in LDAP_TLS_UNVERIFIED_DETAIL and "bind" not in d.events


@pytest.mark.asyncio
async def test_the_computers_page_names_the_certificate_failure(monkeypatch, pki, trusted, served):
    from sidecar.app import admin_directory_computers as comp

    d = served(pki["wrong_host"], ldaps=True)
    cfg = {"connectionUrl": [d.url()], "bindDn": [BIND_DN], "bindCredential": [PW], "usersDn": [USERS_DN],
           "startTls": ["false"]}

    async def _token(_client):
        return "kc-token"

    async def _components(_client, _token):
        return [{"config": cfg}]

    monkeypatch.setattr(comp, "_kc_configured", lambda: True)
    monkeypatch.setattr(comp, "_master_token", _token)
    monkeypatch.setattr(comp, "_list_user_storage_components", _components)
    monkeypatch.setattr(comp, "_pick_ldap_component", lambda comps: comps[0])
    monkeypatch.setattr(comp, "_last_sync_iso_from_component", lambda _c: None)
    with pytest.raises(HTTPException) as err:
        await comp._fetch_ldap_computers(search="")
    assert err.value.status_code == 502
    assert UNVERIFIED in err.value.detail
    assert "bind" not in d.events


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["browse", "sync"])
async def test_directory_sync_names_the_certificate_failure(monkeypatch, pki, trusted, served, action):
    from sidecar.app.directory_sync import service as dsvc
    from sidecar.app.directory_sync.models import SyncPolicy

    d = served(pki["untrusted_ca"], ldaps=False)
    published: list[tuple[str, dict]] = []

    async def _bind():
        return {"connection_url": d.url(), "bind_dn": BIND_DN, "bind_password": PW, "users_dn": USERS_DN,
                "use_start_tls": True}

    async def _policy(_tenant):
        return SyncPolicy(selected_ou_dns=[USERS_DN], include_users=True, include_computers=True,
                          include_groups=False)

    async def _none(*_a, **_k):
        return None

    async def _publish(event_id, **fields):
        published.append((event_id, fields))

    monkeypatch.setattr(dsvc, "_load_federation_bind", _bind)
    monkeypatch.setattr(dsvc, "_publish", _publish)
    monkeypatch.setattr(dsvc.store, "load_policy", _policy)
    monkeypatch.setattr(dsvc.store, "load_snapshot", _none)
    with pytest.raises(HTTPException) as err:
        if action == "browse":
            await dsvc.browse_ous()
        else:
            await dsvc.sync_now(SimpleNamespace(tenant_id="global", user_id="admin"), auto=True)
    assert err.value.status_code == 502
    assert UNVERIFIED in err.value.detail
    assert ("identity.ldap_unreachable", UNVERIFIED) in [(e, f.get("detail")) for e, f in published]
    assert "bind" not in d.events and "bind_plaintext" not in d.events


# --- the helper's own checks (an ldap3 stand-in: no real TLS 1.0/1.1 peer is reachable) ---------


class _ScriptedLdap3:
    """ldap3 stand-in. Once TLS is 'up' the socket reports ``tls_version``; records the Tls settings and the bind."""

    NONE, SIMPLE, SUBTREE, BASE = "NONE", "SIMPLE", "SUBTREE", "BASE"

    def __init__(self, *, tls_version: str | None = "TLSv1.3", start_tls_ok: bool = True) -> None:
        self.seen: dict = {"bind": False}
        fake = self

        class Tls:
            def __init__(self, **kw):
                fake.seen["tls"] = kw

        class Server:
            def __init__(self, url, **kw):
                fake.seen["server"] = kw
                self.ssl = url.strip().lower().startswith("ldaps://")

        class Connection:
            def __init__(self, server, **_kw):
                self.server = server
                self.socket = SimpleNamespace()  # a plain socket has no TLS version
                self.result: dict = {}
                self.response: list = []
                self.entries: list = []
                self.last_error = None

            def open(self):
                if self.server.ssl:
                    self.socket = SimpleNamespace(version=lambda: tls_version)

            def start_tls(self, **_kw):
                if start_tls_ok:
                    self.socket = SimpleNamespace(version=lambda: tls_version)
                return start_tls_ok

            def bind(self):
                fake.seen["bind"] = True
                return True

            def search(self, **_kw):
                self.result = {"result": 0, "description": "success"}
                self.response = [{"type": "searchResEntry", "dn": "DC=corp,DC=example"}]
                return True

            def unbind(self):
                return None

        self.Tls, self.Server, self.Connection = Tls, Server, Connection


def _url(transport: str) -> str:
    return "ldaps://dc01.corp.example:636" if transport == "ldaps" else "ldap://dc01.corp.example:389"


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("site", CALL_SITES)
def test_every_connection_requires_a_verified_certificate_from_the_system_bundle(monkeypatch, site, transport):
    fake = _ScriptedLdap3()
    monkeypatch.setitem(sys.modules, "ldap3", fake)
    assert CALL_SITES[site](_url(transport), transport == "starttls") == "ok"
    # CERT_REQUIRED; no CA file (= system bundle); no valid_names (ldap3 matches the URL host after the
    # handshake, core/tls.py:239-240); no protocol pin here: open_ldap refuses a socket below TLS 1.2 after the
    # handshake (test_tls_below_1_2_or_not_up_is_refused_before_the_bind)
    assert fake.seen["tls"] == {"validate": ssl.CERT_REQUIRED}
    assert fake.seen["server"]["tls"] is not None


@pytest.mark.parametrize("version", ["TLSv1", "TLSv1.1", None])
@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("site", CALL_SITES)
def test_tls_below_1_2_or_not_up_is_refused_before_the_bind(monkeypatch, site, transport, version):
    fake = _ScriptedLdap3(tls_version=version)
    monkeypatch.setitem(sys.modules, "ldap3", fake)
    assert CALL_SITES[site](_url(transport), transport == "starttls") == UNVERIFIED
    assert fake.seen["bind"] is False


@pytest.mark.parametrize("site", CALL_SITES)
def test_starttls_that_did_not_start_never_binds_in_plaintext(monkeypatch, site):
    fake = _ScriptedLdap3(start_tls_ok=False)
    monkeypatch.setitem(sys.modules, "ldap3", fake)
    assert CALL_SITES[site](_url("starttls"), True) == UNVERIFIED
    assert fake.seen["bind"] is False

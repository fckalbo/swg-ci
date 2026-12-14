# vendored from goblin@ebe4324 bridge/goblin_hop.py; do not edit here
"""Sidecar hop client: Amastan → Goblin control.

Copy this file to ``sidecar/app/goblin_hop.py``. When ``RBI_ENGINE=goblin`` and
``GOBLIN_HOP_URL`` + ``GOBLIN_HOP_TOKEN`` are set, session create/destroy/list go to
Goblin instead of Kasm.

Prefer :class:`GoblinHop` and :func:`from_env`. Module-level helpers remain for older
callers but are deprecated.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

logger = logging.getLogger("goblin.hop")

PACK_IDS = ("firefox", "brave", "chrome")
_SESSION_ID_RE = re.compile(r"^gbl_[0-9a-f]{16}$")
_DEFAULT_FORBIDDEN_HOSTS = frozenset({"0.0.0.0", "::"})


def _appliance_plane_hosts() -> frozenset[str]:
    hosts: set[str] = set()
    for key in ("SWG_MGMT_IP", "SWG_DATA_IP"):
        val = (os.getenv(key) or "").strip()
        if val:
            hosts.add(val)
    return frozenset(hosts)


def _appliance_mode_active() -> bool:
    return os.getenv("SWG_APPLIANCE_MODE", "0").strip().lower() in ("1", "true", "yes")


def _appliance_forbidden_hosts() -> frozenset[str]:
    return _DEFAULT_FORBIDDEN_HOSTS | _appliance_plane_hosts()


def _resolved_forbidden_hosts() -> frozenset[str] | None:
    """Fail closed in appliance mode when plane IPs are not configured."""
    if _appliance_mode_active():
        mgmt = (os.getenv("SWG_MGMT_IP") or "").strip()
        data = (os.getenv("SWG_DATA_IP") or "").strip()
        if not mgmt or not data:
            logger.warning(
                "Goblin hop disabled: SWG_APPLIANCE_MODE without SWG_MGMT_IP and SWG_DATA_IP"
            )
            return None
    return _appliance_forbidden_hosts()
_INET_ATON_RE = re.compile(
    r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$",
    re.IGNORECASE,
)
_CREATED_BY_OK = re.compile(r"[^a-zA-Z0-9._:@-]+")


def normalize_user_key(raw: str | None) -> str:
    """Match ``control.app._hop_created_by`` (replicated here; do not import control)."""
    s = _CREATED_BY_OK.sub("", (raw or "").strip())[:96]
    if not s:
        return "amastan_hop"
    if s.startswith("amastan"):
        return s[:128]
    return f"amastan:{s}"[:128]


def redact(url: str) -> str:
    """Return *url* with one-time ticket query param ``t`` removed (safe for logs)."""
    parsed = urlparse(url)
    if not parsed.query:
        return url
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs.pop("t", None)
    new_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def target_host(url: str | None) -> str | None:
    if not url:
        return None
    host = (urlparse(url).hostname or "").strip().lower()
    return host or None


def _looks_inet_aton_form(host: str) -> bool:
    raw = host.strip().rstrip(".").lower()
    if raw.isdigit():
        return True
    return bool(_INET_ATON_RE.match(raw))


def _parse_ip_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    raw = host.strip().rstrip(".").lower()
    if not raw:
        raise ValueError("host is required")
    if raw.isdigit():
        value = int(raw)
        if value < 0 or value > 0xFFFFFFFF:
            raise ValueError(f"host {host!r} is not allowed")
        return ipaddress.IPv4Address(value)
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        if _looks_inet_aton_form(raw):
            try:
                packed = socket.inet_aton(raw)
            except OSError as exc:
                raise ValueError(f"host {host!r} is not allowed") from exc
            return ipaddress.IPv4Address(packed)
        raise ValueError(f"host {host!r} is not allowed")
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _host_is_ip_literal(host: str) -> bool:
    raw = host.strip().rstrip(".").lower()
    if _looks_inet_aton_form(raw):
        return True
    try:
        ipaddress.ip_address(raw)
        return True
    except ValueError:
        return False


def _is_loopback_hostname(host: str) -> bool:
    identity = host.strip().rstrip(".").lower()
    return identity == "localhost" or identity.endswith(".localhost")


def _env_truthy(name: str) -> bool:
    return (os.getenv(name) or "").strip().lower() in {"1", "true", "yes", "on"}


def host_identity(host: str) -> str:
    """Canonical host string for equality / forbidden-set checks."""
    if _host_is_ip_literal(host):
        return str(_parse_ip_host(host))
    return host.strip().rstrip(".").lower()


def _reject_unsafe_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_local: bool,
) -> None:
    if addr.is_unspecified:
        raise ValueError(f"host {addr!s} is not allowed")
    if addr.is_link_local:
        raise ValueError(f"host {addr!s} is not allowed")
    if addr.is_loopback and not allow_local:
        raise ValueError(f"host {addr!s} is not allowed")


def validate_host_allowed(
    host: str,
    *,
    forbidden_hosts: frozenset[str],
    allow_local: bool = False,
) -> str:
    """Validate and return display hostname (non-bracketed); raises ValueError if not allowed."""
    if _is_loopback_hostname(host):
        if not allow_local:
            raise ValueError(f"base URL host {host!r} is not allowed")
        return host.strip().rstrip(".").lower()

    identity: str
    loopback_ip = False
    if _host_is_ip_literal(host):
        addr = _parse_ip_host(host)
        _reject_unsafe_ip(addr, allow_local=allow_local)
        identity = str(addr)
        loopback_ip = addr.is_loopback
    else:
        identity = host.strip().rstrip(".").lower()
        if not identity:
            raise ValueError("host is required")

    forbidden_identities = {host_identity(h) for h in forbidden_hosts}
    lab_identities = {host_identity(h) for h in _appliance_plane_hosts()}
    exempt_forbidden = allow_local and (loopback_ip or identity in lab_identities)
    if identity in forbidden_identities and not exempt_forbidden:
        raise ValueError(f"base URL host {identity!r} is not allowed")
    return identity


def format_base_netloc(host: str, port: int | None) -> str:
    if _host_is_ip_literal(host):
        addr = _parse_ip_host(host)
        if isinstance(addr, ipaddress.IPv6Address):
            base = f"[{addr.compressed}]"
        else:
            base = str(addr)
    else:
        base = host.strip().rstrip(".").lower()
    if port is None:
        return base
    return f"{base}:{port}"


def validate_base_url(
    url: str,
    *,
    allow_http: bool,
    forbidden_hosts: frozenset[str],
    allow_local: bool = False,
) -> str:
    raw = url.strip().rstrip("/")
    if not raw:
        raise ValueError("base URL is required")
    parsed = urlparse(raw)
    if parsed.username or parsed.password:
        raise ValueError("base URL must not contain userinfo")
    if parsed.path not in {"", "/"}:
        raise ValueError("base URL must not contain a path")
    if parsed.query or parsed.fragment:
        raise ValueError("base URL must not contain query or fragment")
    scheme = (parsed.scheme or "").lower()
    if scheme == "https":
        pass
    elif scheme == "http":
        if not allow_http:
            raise ValueError("HTTPS is required for Goblin hop base URL (set allow_http=True to override)")
    else:
        raise ValueError("base URL scheme must be http or https")
    host = parsed.hostname
    if not host:
        raise ValueError("base URL host is required")
    validate_host_allowed(host, forbidden_hosts=forbidden_hosts, allow_local=allow_local)
    netloc = format_base_netloc(host, parsed.port)
    return f"{scheme}://{netloc}"


def require_session_id(session_id: str) -> str:
    sid = (session_id or "").strip()
    if not _SESSION_ID_RE.match(sid):
        raise ValueError(f"invalid session id {session_id!r}")
    return sid


def parse_iso_utc(stamp: str | None) -> datetime | None:
    if not stamp:
        return None
    raw = stamp.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# --- Exceptions ---


class GoblinHopError(Exception):
    """Base hop client error."""

    reason: str = "unknown"

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class CapacityFull(GoblinHopError):
    """Concurrent or resource capacity gate (HTTP 429). ``reason`` is ``max_sessions``, ``ram``, ``cpu``, or ``ports``."""

    def __init__(
        self,
        message: str,
        *,
        capacity_reason: str,
        retry_after: int | None,
        active: int | None,
        max_sessions: int | None,
    ) -> None:
        super().__init__(message, status_code=429)
        if capacity_reason not in {"max_sessions", "ram", "cpu", "ports"}:
            capacity_reason = "max_sessions"
        self.reason = capacity_reason
        self.capacity_reason = capacity_reason
        self.retry_after = retry_after
        self.active = active
        self.max_sessions = max_sessions


class NotPinned(GoblinHopError):
    reason = "not_pinned"

    def __init__(self, message: str = "image is not pinned") -> None:
        super().__init__(message, status_code=422)


class ImageNotPulled(GoblinHopError):
    reason = "image_not_pulled"

    def __init__(self, message: str = "image not pulled") -> None:
        super().__init__(message, status_code=409)


class FirewallMissing(GoblinHopError):
    reason = "firewall_missing"

    def __init__(self, message: str = "session firewall not installed") -> None:
        super().__init__(message, status_code=503)


class NetworkNeedsMigration(GoblinHopError):
    reason = "network_needs_migration"

    def __init__(self, message: str = "session network needs migration") -> None:
        super().__init__(message, status_code=503)


class ProxyRouteFailed(GoblinHopError):
    reason = "proxy_route_failed"

    def __init__(self, message: str = "failed to configure front proxy route") -> None:
        super().__init__(message, status_code=503)


class Unauthorized(GoblinHopError):
    reason = "unauthorized"

    def __init__(self, message: str = "unauthorized") -> None:
        super().__init__(message, status_code=401)


class Unavailable(GoblinHopError):
    reason = "unavailable"

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message, status_code=status_code)


# --- Response types ---


@dataclass(frozen=True)
class ImageInfo:
    image_id: str
    friendly_name: str
    name: str
    enabled: bool
    digest: str | None
    pulled: bool


@dataclass(frozen=True)
class ImagesResult:
    max_sessions: int
    product_max_sessions: int | None
    images: tuple[ImageInfo, ...]


def _session_repr(self: Session) -> str:
    parts: list[str] = []
    for f in fields(self):
        val = getattr(self, f.name)
        if f.name == "connect_url" and isinstance(val, str):
            val = redact(val)
        parts.append(f"{f.name}={val!r}")
    return f"{type(self).__name__}({', '.join(parts)})"


@dataclass(frozen=True)
class Session:
    id: str
    connect_url: str = field(repr=False)
    image_id: str = ""
    expires_at: str | None = None
    created_by: str | None = None
    engine: str = "goblin"
    status: str | None = None
    target_url: str | None = None
    ticket_expires_at: str | None = None
    session_ip: str | None = None

    __repr__ = _session_repr


def _ticket_repr(self: TicketResult) -> str:
    return (
        f"TicketResult(session_id={self.session_id!r}, "
        f"connect_url={redact(self.connect_url)!r}, expires_at={self.expires_at!r})"
    )


@dataclass(frozen=True)
class TicketResult:
    session_id: str
    connect_url: str = field(repr=False)
    expires_at: str | None = None

    __repr__ = _ticket_repr


@dataclass(frozen=True)
class Overview:
    available: bool
    active: int
    max_sessions: int
    remaining: int | None
    raw: dict[str, Any]


def _detail_str(payload: Any) -> str:
    if isinstance(payload, dict):
        inner = payload.get("detail")
        if isinstance(inner, str):
            return inner
        if isinstance(inner, dict):
            nested = inner.get("detail")
            if isinstance(nested, str):
                return nested
    if isinstance(payload, str):
        return payload
    return ""


def _detail_dict(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    raw = payload.get("detail")
    if isinstance(raw, dict):
        return raw
    return {}


def map_http_error(status: int, body: Any) -> GoblinHopError:
    detail = _detail_str(body)
    if status == 401 or (status == 403 and "token" in detail.lower()):
        return Unauthorized(detail or "token required")
    if status == 422 and detail == "image is not pinned":
        return NotPinned()
    if status == 422:
        return Unavailable(detail or "request rejected", status_code=422)
    if status == 429:
        d = _detail_dict(body)
        return CapacityFull(
            detail or "capacity full",
            capacity_reason=str(d.get("reason") or "max_sessions"),
            retry_after=d.get("retry_after_seconds"),
            active=d.get("active"),
            max_sessions=d.get("max_sessions"),
        )
    if status == 409 and detail == "image not pulled":
        return ImageNotPulled()
    if status == 503 and detail == "session firewall not installed":
        return FirewallMissing()
    if status == 503 and detail == "session network needs migration":
        return NetworkNeedsMigration()
    if status == 503 and detail == "failed to configure front proxy route":
        return ProxyRouteFailed()
    if status == 503 and detail == "proxy control lane unavailable":
        return Unavailable(detail, status_code=503)
    if status >= 500:
        return Unavailable(detail or f"Goblin returned HTTP {status}", status_code=status)
    return Unavailable(detail or f"Goblin returned HTTP {status}", status_code=status)

class GoblinHop:
    """Async client for the Goblin hop API."""

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        ca_file: str | None = None,
        allow_http: bool = False,
        allow_local: bool = False,
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
        forbidden_hosts: frozenset[str] | None = None,
    ) -> None:
        self.token = token.strip()
        if not self.token:
            raise ValueError("token is required")
        hosts = forbidden_hosts if forbidden_hosts is not None else _DEFAULT_FORBIDDEN_HOSTS
        self.base_url = validate_base_url(
            base_url,
            allow_http=allow_http,
            forbidden_hosts=hosts,
            allow_local=allow_local,
        )
        self.allow_http = allow_http
        self.allow_local = allow_local
        self.timeout = timeout
        self._transport = transport
        self._verify: str | bool = ca_file if ca_file else True
        self._forbidden_hosts = hosts
        self._http_warned = False
        if allow_http and urlparse(self.base_url).scheme == "http" and not self._http_warned:
            logger.warning("Goblin hop using plaintext HTTP for base_url=%s", self.base_url)
            self._http_warned = True
        if allow_local:
            logger.warning("Goblin hop allow_local enabled base_url=%s", self.base_url)

    @classmethod
    def from_env(
        cls,
        *,
        forbidden_hosts: frozenset[str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> GoblinHop | None:
        """Build a client from ``RBI_ENGINE`` / ``GOBLIN_HOP_*`` env vars, or ``None`` if disabled."""
        if engine() != "goblin":
            return None
        url = (os.getenv("GOBLIN_HOP_URL") or "").strip()
        token = (os.getenv("GOBLIN_HOP_TOKEN") or "").strip()
        if not url or not token:
            return None
        ca = (os.getenv("GOBLIN_HOP_CA_FILE") or "").strip() or None
        allow_http = _env_truthy("GOBLIN_HOP_ALLOW_HTTP")
        allow_local = _env_truthy("GOBLIN_HOP_ALLOW_LOCAL")
        if forbidden_hosts is None:
            forbidden_hosts = _resolved_forbidden_hosts()
        if forbidden_hosts is None:
            return None
        try:
            return cls(
                url,
                token,
                ca_file=ca,
                allow_http=allow_http,
                allow_local=allow_local,
                transport=transport,
                forbidden_hosts=forbidden_hosts,
            )
        except ValueError as exc:
            logger.warning("Goblin hop client not configured: %s", exc)
            return None

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self.timeout,
            follow_redirects=False,
            transport=self._transport,
            verify=self._verify,
        )

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            async with self._client() as client:
                return await client.request(method, path, headers=self._headers(), **kwargs)
        except httpx.HTTPError as exc:
            raise Unavailable(f"transport error: {exc}") from exc

    def _raise_for_status(self, response: httpx.Response) -> None:
        if response.is_success:
            return
        try:
            body = response.json()
        except Exception:
            body = response.text
        raise map_http_error(response.status_code, body)

    async def available(self) -> bool:
        try:
            r = await self._request("GET", "/v1/images")
        except Unavailable as exc:
            logger.debug("Goblin hop available probe failed: %s", exc)
            return False
        return r.status_code == 200

    async def overview(self) -> Overview:
        r = await self._request("GET", "/v1/overview")
        self._raise_for_status(r)
        data = r.json()
        return Overview(
            available=bool(data.get("available")),
            active=int(data.get("active") or 0),
            max_sessions=int(data.get("max_sessions") or 0),
            remaining=data.get("remaining"),
            raw=data,
        )

    async def list_images(self) -> ImagesResult:
        r = await self._request("GET", "/v1/images")
        self._raise_for_status(r)
        data = r.json()
        out: list[ImageInfo] = []
        for img in data.get("images") or []:
            iid = str(img.get("id") or img.get("image_id") or "")
            if iid not in PACK_IDS:
                continue
            out.append(
                ImageInfo(
                    image_id=iid,
                    friendly_name=str(img.get("label") or img.get("friendly_name") or iid),
                    name=iid,
                    enabled=True,
                    digest=img.get("digest"),
                    pulled=bool(img.get("pulled")),
                )
            )
        return ImagesResult(
            max_sessions=int(data.get("max_sessions") or 0),
            product_max_sessions=data.get("product_max_sessions"),
            images=tuple(out),
        )

    def _session_from_json(self, data: dict[str, Any]) -> Session:
        sid = data.get("id")
        connect = data.get("connect_url")
        if not sid or not connect:
            raise Unavailable("session response missing id or connect_url", status_code=201)
        require_session_id(str(sid))
        sip = data.get("session_ip")
        return Session(
            id=str(sid),
            connect_url=str(connect),
            image_id=str(data.get("image_id") or "firefox"),
            expires_at=data.get("expires_at"),
            created_by=data.get("created_by"),
            status=data.get("status"),
            target_url=data.get("target_url"),
            session_ip=(str(sip).strip() if sip else None),
        )

    async def create(
        self,
        url: str | None,
        image_id: str,
        created_by: str | None,
        ttl_minutes: int | None = None,
    ) -> Session:
        iid = (image_id or "firefox").strip().lower()
        if iid == "tor-browser":
            raise ValueError("tor-browser cannot be launched via hop")
        if iid not in PACK_IDS:
            raise ValueError(f"unsupported image_id {iid!r}")
        body: dict[str, Any] = {"image_id": iid}
        if url:
            body["url"] = url
        if created_by:
            body["created_by"] = created_by
        if ttl_minutes is not None:
            body["ttl_minutes"] = int(ttl_minutes)
        r = await self._request("POST", "/v1/sessions", json=body)
        self._raise_for_status(r)
        data = r.json()
        session = self._session_from_json(data)
        logger.info(
            "Goblin hop session created id=%s connect=%s image=%s",
            session.id,
            redact(session.connect_url),
            session.image_id,
        )
        return session

    async def ticket(self, session_id: str) -> TicketResult:
        sid = require_session_id(session_id)
        r = await self._request("POST", f"/v1/sessions/{sid}/ticket")
        self._raise_for_status(r)
        data = r.json()
        connect = data.get("connect_url")
        if not connect:
            raise Unavailable("ticket response missing connect_url", status_code=201)
        result = TicketResult(
            session_id=str(data.get("session_id") or sid),
            connect_url=str(connect),
            expires_at=data.get("expires_at"),
        )
        logger.info(
            "Goblin hop ticket issued id=%s connect=%s",
            result.session_id,
            redact(result.connect_url),
        )
        return result

    async def destroy(self, session_id: str) -> bool:
        if not (session_id or "").strip():
            return False
        sid = require_session_id(session_id)
        r = await self._request("DELETE", f"/v1/sessions/{sid}")
        if r.status_code in {200, 404}:
            logger.info("Goblin hop session destroyed id=%s", sid)
            return True
        self._raise_for_status(r)
        return False

    async def list_sessions(self) -> tuple[Session, ...]:
        r = await self._request("GET", "/v1/sessions")
        self._raise_for_status(r)
        data = r.json()
        rows: list[Session] = []
        for item in data.get("sessions") or []:
            if not isinstance(item, dict):
                continue
            sid = item.get("id")
            if not sid:
                continue
            try:
                require_session_id(str(sid))
            except ValueError:
                continue
            rows.append(
                Session(
                    id=str(sid),
                    connect_url="",
                    image_id=str(item.get("image_id") or ""),
                    expires_at=item.get("expires_at"),
                    created_by=item.get("created_by"),
                    status=item.get("status"),
                    target_url=item.get("target_url"),
                )
            )
        return tuple(rows)

    def _session_is_reusable(self, row: Session, *, now: datetime) -> bool:
        if row.status != "running":
            return False
        exp = parse_iso_utc(row.expires_at)
        if exp is None or exp <= now:
            return False
        return True

    async def open_for_user(
        self,
        user_key: str,
        url: str,
        image_id: str,
        *,
        ttl_minutes: int | None = None,
    ) -> Session:
        """Reuse a running session for the same user and target host, or create one.

        Two concurrent opens for the same user can still create two sessions (race).
        The sidecar's own session table remains authoritative for UX bookkeeping.
        """
        norm_user = normalize_user_key(user_key)
        want_host = target_host(url)
        now = datetime.now(timezone.utc)
        sessions = await self.list_sessions()
        for row in sessions:
            if not self._session_is_reusable(row, now=now):
                continue
            if row.created_by != norm_user:
                continue
            if want_host and target_host(row.target_url) != want_host:
                continue
            try:
                fresh = await self.ticket(row.id)
            except Unavailable as exc:
                if exc.status_code == 404:
                    continue
                raise
            return Session(
                id=row.id,
                connect_url=fresh.connect_url,
                image_id=row.image_id,
                expires_at=row.expires_at,
                created_by=row.created_by,
                status=row.status,
                target_url=row.target_url,
                ticket_expires_at=fresh.expires_at,
            )
        return await self.create(url, image_id, norm_user, ttl_minutes)


# --- Deprecated module-level env helpers ---


def hop_url() -> str:
    return (os.getenv("GOBLIN_HOP_URL") or "").strip().rstrip("/")


def hop_token() -> str:
    return (os.getenv("GOBLIN_HOP_TOKEN") or "").strip()


def engine() -> str:
    return (os.getenv("RBI_ENGINE") or "kasm").strip().lower()


def hop_url_allowed(url: str, *, forbidden_hosts: frozenset[str] | None = None) -> bool:
    if forbidden_hosts is None:
        forbidden_hosts = _resolved_forbidden_hosts()
    if forbidden_hosts is None:
        return False
    hosts = forbidden_hosts
    try:
        validate_base_url(
            url,
            allow_http=_env_truthy("GOBLIN_HOP_ALLOW_HTTP"),
            allow_local=_env_truthy("GOBLIN_HOP_ALLOW_LOCAL"),
            forbidden_hosts=hosts,
        )
    except ValueError:
        return False
    return True


def hop_configured() -> bool:
    url = hop_url()
    token = hop_token()
    return bool(url and token and hop_url_allowed(url))


def hop_enabled() -> bool:
    return engine() == "goblin" and hop_configured()


def console_url() -> str | None:
    url = hop_url()
    if url and hop_url_allowed(url):
        return url
    return None


def pack_image_id(image_id: str | None) -> str:
    raw = (image_id or "").strip().lower()
    if raw in PACK_IDS:
        return raw
    return "firefox"


def _legacy_client(transport: httpx.AsyncBaseTransport | None = None) -> GoblinHop | None:
    return GoblinHop.from_env(transport=transport)


def _session_to_legacy_dict(session: Session, *, created_by: str | None = None) -> dict[str, Any]:
    return {
        "kasm_id": session.id,
        "user_id": str(session.created_by or created_by or "amastan_hop"),
        "session_token": None,
        "connect_path": "/",
        "connect_url": session.connect_url,
        "status": session.status or "running",
        "engine": "goblin",
        "image_id": session.image_id,
    }


async def create_session(
    url: str | None = None,
    *,
    image_id: str | None = None,
    created_by: str | None = None,
    ttl_minutes: int | None = None,
) -> dict[str, Any] | None:
    """Deprecated: use :class:`GoblinHop`. Returns legacy Kasm-shaped dict or capacity denial."""
    if not hop_enabled():
        return None
    client = _legacy_client()
    if client is None:
        return None
    if (image_id or "").strip().lower() == "tor-browser":
        logger.warning("Goblin hop create refused tor-browser")
        return None
    iid = pack_image_id(image_id)
    try:
        session = await client.create(url, iid, created_by, ttl_minutes)
    except CapacityFull as exc:
        return {
            "denied": True,
            "reason": exc.reason,
            "active": exc.active,
            "max_sessions": exc.max_sessions,
            "engine": "goblin",
        }
    except ValueError:
        logger.warning("Goblin hop create refused image_id=%s", image_id)
        return None
    except GoblinHopError:
        logger.warning("Goblin hop create failed", exc_info=True)
        return None
    return _session_to_legacy_dict(session, created_by=created_by)


async def destroy_session(session_id: str, user_id: str | None = None) -> bool:
    """Deprecated: use :class:`GoblinHop.destroy`. ``user_id`` is ignored."""
    del user_id
    if not hop_configured():
        return False
    client = _legacy_client()
    if client is None:
        return False
    try:
        return await client.destroy(session_id)
    except (GoblinHopError, ValueError):
        logger.warning("Goblin hop destroy failed id=%s", session_id, exc_info=True)
        return False


async def list_images() -> list[dict[str, Any]]:
    """Deprecated: use :class:`GoblinHop.list_images`."""
    if not hop_enabled():
        return []
    client = _legacy_client()
    if client is None:
        return []
    try:
        result = await client.list_images()
    except GoblinHopError:
        logger.warning("Goblin hop list images failed", exc_info=True)
        return []
    return [
        {
            "image_id": img.image_id,
            "friendly_name": img.friendly_name,
            "name": img.name,
            "enabled": img.enabled,
            "digest": img.digest,
            "pulled": img.pulled,
        }
        for img in result.images
    ]


async def fetch_overview() -> dict[str, Any] | None:
    """Deprecated: use :class:`GoblinHop.overview`."""
    if not hop_enabled():
        return None
    client = _legacy_client()
    if client is None:
        return None
    try:
        ov = await client.overview()
    except GoblinHopError:
        logger.warning("Goblin hop overview failed", exc_info=True)
        return None
    return ov.raw


async def is_available() -> bool:
    """Deprecated: use :class:`GoblinHop.available`."""
    if not hop_enabled():
        return False
    client = _legacy_client()
    if client is None:
        return False
    return await client.available()
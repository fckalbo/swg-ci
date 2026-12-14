"""Microsoft Graph client abstraction — sim, fixture/Dev Proxy HTTP, live scaffold."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import quote

from .errors import (
    GraphDeltaExpiredError,
    GraphScopeError,
    GraphThrottleError,
)


@dataclass
class GraphDriveItem:
    item_id: str
    drive_id: str
    name: str
    path: str
    owner_upn: str | None
    share_scope: str  # anonymous|external|organization|unknown
    size_bytes: int
    mime_type: str | None
    web_url: str | None
    content_bytes: bytes | None = None  # only when download requested / sim


@dataclass
class GraphOAuthApp:
    app_id: str
    display_name: str
    risk: str  # high|medium|low
    owner_upn: str | None = None
    permissions: list[str] = field(default_factory=list)


@dataclass
class GraphGuest:
    upn: str
    display_name: str
    stale_days: int
    last_sign_in_days_ago: int | None = None


class GraphClient(Protocol):
    async def list_external_shares(self, *, delta_token: str | None = None) -> dict[str, Any]:
        """Return {items: list[GraphDriveItem], next_delta: str|None}."""
        ...

    async def download_item(self, item: GraphDriveItem, *, max_bytes: int) -> bytes:
        ...

    async def list_risky_oauth_apps(self) -> list[GraphOAuthApp]:
        ...

    async def list_stale_guests(self, *, stale_days: int = 90) -> list[GraphGuest]:
        ...


class SimGraphClient:
    """Deterministic lab Graph — shares + cheap oauth/guest inventory (Admin Enable lab sim)."""

    def __init__(self, *, seed: str = "lab", chaos: str | None = None) -> None:
        self.seed = seed
        self.chaos = (chaos or "").strip().lower() or None

    async def list_external_shares(self, *, delta_token: str | None = None) -> dict[str, Any]:
        if self.chaos == "throttle":
            raise GraphThrottleError(
                "sim 429", until=datetime.now(UTC) + timedelta(minutes=5)
            )
        if self.chaos == "scope_missing":
            raise GraphScopeError("sim missing Files.Read.All")
        if self.chaos == "delta_expired" and delta_token:
            raise GraphDeltaExpiredError("sim delta expired")
        if self.chaos == "egress_blocked":
            raise ConnectionError("sim egress blocked")
        if delta_token == "sim-delta-1":
            return {"items": [], "next_delta": "sim-delta-1"}
        items = [
            GraphDriveItem(
                item_id="sim-item-ssn",
                drive_id="sim-drive-1",
                name="payroll-export.txt",
                path="/Shared/Finance/payroll-export.txt",
                owner_upn="alice@contoso.test",
                share_scope="anonymous",
                size_bytes=120,
                mime_type="text/plain",
                web_url="https://contoso.sharepoint.com/sim/payroll-export.txt",
                content_bytes=(
                    b"Employee roster\nSSN: 212-55-1234\nName: Alice Example\n"
                ),
            ),
            GraphDriveItem(
                item_id="sim-item-clean",
                drive_id="sim-drive-1",
                name="readme.txt",
                path="/Shared/readme.txt",
                owner_upn="bob@contoso.test",
                share_scope="external",
                size_bytes=40,
                mime_type="text/plain",
                web_url="https://contoso.sharepoint.com/sim/readme.txt",
                content_bytes=b"Public project notes - no secrets.\n",
            ),
            GraphDriveItem(
                item_id="sim-item-org",
                drive_id="sim-drive-1",
                name="internal-only.docx",
                path="/Internal/internal-only.docx",
                owner_upn="carol@contoso.test",
                share_scope="organization",
                size_bytes=10,
                mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                web_url="https://contoso.sharepoint.com/sim/internal-only.docx",
                content_bytes=b"PK\x03\x04org-only",
            ),
        ]
        return {"items": items, "next_delta": "sim-delta-1"}

    async def download_item(self, item: GraphDriveItem, *, max_bytes: int) -> bytes:
        raw = item.content_bytes or b""
        return raw[: max(0, int(max_bytes))]

    async def list_risky_oauth_apps(self) -> list[GraphOAuthApp]:
        if self.chaos in ("throttle", "scope_missing", "egress_blocked"):
            return []
        return [
            GraphOAuthApp(
                app_id="sim-oauth-risky",
                display_name="Shadow Backup Tool",
                risk="high",
                owner_upn="alice@contoso.test",
                permissions=["Files.ReadWrite.All", "Mail.Read"],
            )
        ]

    async def list_stale_guests(self, *, stale_days: int = 90) -> list[GraphGuest]:
        if self.chaos in ("throttle", "scope_missing", "egress_blocked"):
            return []
        return [
            GraphGuest(
                upn="guest.old@fabrikam.test",
                display_name="Old Guest",
                stale_days=stale_days + 30,
                last_sign_in_days_ago=stale_days + 30,
            )
        ]


def _resp_json(resp: Any) -> Any:
    if hasattr(resp, "json") and callable(resp.json):
        try:
            return resp.json()
        except Exception:
            pass
    raw = getattr(resp, "content", None) or b""
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def _parse_drive_items(payload: Any) -> list[GraphDriveItem]:
    rows = []
    if isinstance(payload, dict):
        rows = list(payload.get("value") or [])
    elif isinstance(payload, list):
        rows = payload
    out: list[GraphDriveItem] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        drive_id = str((row.get("parentReference") or {}).get("driveId") or "unknown-drive")
        path = str((row.get("parentReference") or {}).get("path") or "")
        owner = None
        created = row.get("createdBy") or {}
        if isinstance(created, dict):
            user = created.get("user") or {}
            if isinstance(user, dict):
                owner = (user.get("email") or user.get("userPrincipalName") or "").lower() or None
        scope = str(row.get("amastanShareScope") or row.get("share_scope") or "external").lower()
        if scope not in ("anonymous", "external", "organization", "unknown"):
            scope = "external"
        mime = None
        file_obj = row.get("file")
        if isinstance(file_obj, dict):
            mime = file_obj.get("mimeType")
        out.append(
            GraphDriveItem(
                item_id=str(row.get("id") or ""),
                drive_id=drive_id,
                name=str(row.get("name") or ""),
                path=path,
                owner_upn=owner,
                share_scope=scope,
                size_bytes=int(row.get("size") or 0),
                mime_type=mime,
                web_url=row.get("webUrl"),
            )
        )
    return out


class HttpGraphClient:
    """Graph HTTP client — fixture/Dev Proxy transport or injectable live transport."""

    def __init__(
        self,
        *,
        entra_tenant_id: str,
        app_id: str,
        cert_pem: bytes,
        key_pem: bytes,
        transport: Any | None = None,
        cert_expires_at: datetime | None = None,
        graph_base: str | None = None,
    ):
        self.entra_tenant_id = entra_tenant_id
        self.app_id = app_id
        self._cert_pem = cert_pem
        self._key_pem = key_pem
        self._transport = transport
        self._fp = hashlib.sha256(cert_pem).hexdigest()[:8]
        self.cert_expires_at = cert_expires_at
        self.graph_base = (graph_base or "https://graph.microsoft.com/v1.0").rstrip("/")

    def _check_cert(self) -> None:
        if self.cert_expires_at is None:
            return
        exp = self.cert_expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        remaining = exp - datetime.now(UTC)
        if remaining.total_seconds() < 0:
            from .errors import GraphCertError

            raise GraphCertError("client certificate expired")
        if remaining < timedelta(days=14):
            from .errors import GraphCertError

            raise GraphCertError(
                f"client certificate expiring in {int(remaining.total_seconds() // 86400)}d"
            )

    async def _request(self, method: str, url: str) -> Any:
        self._check_cert()
        if self._transport is None:
            raise NotImplementedError(
                f"HttpGraphClient needs transport "
                f"(fixture/Dev Proxy/live) fp={self._fp}"
            )
        resp = await self._transport(method, url)
        status = int(getattr(resp, "status_code", getattr(resp, "status", 0)) or 0)
        if status == 429:
            headers = getattr(resp, "headers", {}) or {}
            ra = headers.get("Retry-After") or headers.get("retry-after")
            until = None
            if ra:
                try:
                    until = datetime.now(UTC) + timedelta(seconds=int(ra))
                except Exception:
                    until = datetime.now(UTC) + timedelta(minutes=5)
            raise GraphThrottleError(
                "graph 429", until=until or datetime.now(UTC) + timedelta(minutes=5)
            )
        if status in (401, 403):
            raise GraphScopeError(f"graph {status} scope or consent")
        if status == 410:
            raise GraphDeltaExpiredError("graph delta expired")
        if status >= 400:
            raise ConnectionError(f"graph HTTP {status}")
        return resp

    async def list_external_shares(self, *, delta_token: str | None = None) -> dict[str, Any]:
        # Fixture/Dev Proxy mocks sharedWithMe; live Graph uses same path when permitted.
        url = f"{self.graph_base}/me/drive/sharedWithMe"
        if delta_token:
            url = f"{url}?$skiptoken={quote(delta_token)}"
        resp = await self._request("GET", url)
        items = _parse_drive_items(_resp_json(resp))
        next_delta = None
        payload = _resp_json(resp)
        if isinstance(payload, dict):
            next_delta = payload.get("@odata.nextLink") or payload.get("next_delta")
        return {"items": items, "next_delta": next_delta or "http-delta-1"}

    async def download_item(self, item: GraphDriveItem, *, max_bytes: int) -> bytes:
        url = (
            f"{self.graph_base}/drives/{quote(item.drive_id)}"
            f"/items/{quote(item.item_id)}/content"
        )
        resp = await self._request("GET", url)
        content = getattr(resp, "content", None)
        if content is None and hasattr(resp, "aread"):
            content = await resp.aread()
        return (content or b"")[: max(0, int(max_bytes))]

    async def list_risky_oauth_apps(self) -> list[GraphOAuthApp]:
        resp = await self._request("GET", f"{self.graph_base}/servicePrincipals")
        payload = _resp_json(resp) or {}
        rows = payload.get("value") if isinstance(payload, dict) else []
        out: list[GraphOAuthApp] = []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            risk = str(row.get("amastanRisk") or "medium").lower()
            perms = row.get("amastanPermissions") or []
            if not isinstance(perms, list):
                perms = []
            out.append(
                GraphOAuthApp(
                    app_id=str(row.get("appId") or row.get("id") or ""),
                    display_name=str(row.get("displayName") or ""),
                    risk=risk,
                    owner_upn=(row.get("amastanOwnerUpn") or None),
                    permissions=[str(p) for p in perms],
                )
            )
        return out

    async def list_stale_guests(self, *, stale_days: int = 90) -> list[GraphGuest]:
        url = f"{self.graph_base}/users?$filter=userType%20eq%20'Guest'"
        resp = await self._request("GET", url)
        payload = _resp_json(resp) or {}
        rows = payload.get("value") if isinstance(payload, dict) else []
        out: list[GraphGuest] = []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            if str(row.get("userType") or "").lower() not in ("guest", ""):
                # fixture marks Guest; live may omit when filter applied
                if "guest" not in str(row.get("userPrincipalName") or "").lower():
                    continue
            days = int(row.get("amastanStaleDays") or stale_days + 1)
            out.append(
                GraphGuest(
                    upn=str(row.get("userPrincipalName") or ""),
                    display_name=str(row.get("displayName") or ""),
                    stale_days=days,
                    last_sign_in_days_ago=int(
                        row.get("amastanLastSignInDaysAgo") or days
                    ),
                )
            )
        return out


def build_client(
    *,
    sim_mode: bool,
    material: dict[str, Any] | None,
    chaos: str | None = None,
    transport: Any | None = None,
    cert_expires_at: datetime | None = None,
    graph_mode: str | None = None,
) -> GraphClient:
    """Build Graph client.

    Modes:
    - sim (default product lab): SimGraphClient
    - fixture: HttpGraphClient + in-process Dev Proxy mock file
    - otherwise: HttpGraphClient with provided transport (or NotImplemented)
    """
    from .. import config

    mode = (graph_mode or getattr(config, "SAAS_POSTURE_GRAPH_MODE", "") or "").strip().lower()
    if sim_mode and mode not in ("fixture", "proxy", "live"):
        return SimGraphClient(chaos=chaos)
    if mode == "sim" or (sim_mode and mode == ""):
        return SimGraphClient(chaos=chaos)

    mat = material or {
        "entra_tenant_id": "fixture-entra",
        "app_id": "fixture-app",
        "cert_pem": b"-----BEGIN CERTIFICATE-----\nFX\n-----END CERTIFICATE-----\n",
        "key_pem": b"-----BEGIN PRIVATE KEY-----\nFX\n-----END PRIVATE KEY-----\n",
    }
    tr = transport
    if tr is None and mode in ("fixture", "proxy"):
        # proxy mode: still use fixture file in-process unless SAAS_POSTURE_GRAPH_PROXY_URL set
        # (full Dev Proxy MITM is operator-side; in-process fixture matches the same JSON)
        from .fixture_transport import make_fixture_transport

        tr = make_fixture_transport()
    base = (getattr(config, "SAAS_POSTURE_GRAPH_BASE", None) or "").strip() or None
    return HttpGraphClient(
        entra_tenant_id=str(mat["entra_tenant_id"]),
        app_id=str(mat["app_id"]),
        cert_pem=mat["cert_pem"],
        key_pem=mat["key_pem"],
        transport=tr,
        cert_expires_at=cert_expires_at,
        graph_base=base,
    )

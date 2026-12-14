"""Server-side Neko login for ticket exchange (HTTP to session container)."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

import httpx

from .neko_policy import session_login_username

logger = logging.getLogger(__name__)

ALLOWED_NEKO_COOKIE_NAMES = frozenset({"NEKO_SESSION"})

NEKO_LOGIN_STARTUP_TIMEOUT_SECONDS = 20.0

# Retry while Neko listens intermittently during startup (port accept then RST).
NEKO_LOGIN_RETRYABLE_EXC = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.ReadTimeout,
    httpx.ReadError,
    httpx.RemoteProtocolError,
)


class NekoLoginError(RuntimeError):
    """Neko login failed after retries or returned an unusable response."""


class NekoLoginNoCookieError(NekoLoginError):
    """Neko returned 200 but no allowed session cookie."""


@dataclass(frozen=True)
class NekoLoginResult:
    cookies: list[str]
    token: str | None


def session_path_prefix(session_id: str) -> str:
    return f"/s/{session_id}/"


def neko_container_base(session_id: str, *, port: int = 8080) -> str:
    host = f"goblin-{session_id}"
    prefix = session_path_prefix(session_id)
    return f"http://{host}:{int(port)}{prefix}"


def seconds_until_expiry(expires_at: str, *, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    raw = (expires_at or "").strip()
    try:
        exp = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return 3600
    return max(0, int((exp - now).total_seconds()))


def _cookies_from_response(response: httpx.Response) -> list[str]:
    out: list[str] = []
    multi = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
    if not multi:
        single = response.headers.get("set-cookie")
        if single:
            multi = [single]
    for header in multi:
        if header:
            out.append(header.strip())
    return out


def _cookie_name_allowed(cookie_line: str) -> bool:
    name = cookie_line.split("=", 1)[0].strip()
    return name in ALLOWED_NEKO_COOKIE_NAMES


def _rescript_cookie(cookie: str, session_id: str, *, max_age: int | None) -> str:
    path = session_path_prefix(session_id)
    name_val = cookie.split(";", 1)[0].strip()
    if not name_val or "=" not in name_val:
        return cookie
    parts = [name_val, f"Path={path}", "Secure", "HttpOnly", "SameSite=Strict"]
    if max_age is not None and max_age > 0:
        parts.append(f"Max-Age={int(max_age)}")
    return "; ".join(parts)


def _neko_health_probe(http: httpx.Client, base: str) -> tuple[int | None, str]:
    health_url = urljoin(base, "health")
    try:
        response = http.get(health_url, timeout=2.0)
    except NEKO_LOGIN_RETRYABLE_EXC:
        return None, health_url
    return response.status_code, health_url


def _login_once(
    session_id: str,
    password: str,
    *,
    base: str,
    http: httpx.Client,
    max_age: int | None,
) -> NekoLoginResult:
    login_url = urljoin(base, "api/login")
    username = session_login_username()
    response = http.post(login_url, json={"username": username, "password": password})
    if response.status_code != 200:
        logger.warning("neko login failed session=%s status=%s", session_id, response.status_code)
        raise NekoLoginError(f"neko login failed: {response.status_code}")
    token = None
    try:
        body: dict[str, Any] = response.json()
        token = str(body.get("token") or "") or None
    except Exception:
        token = None
    raw_cookies = _cookies_from_response(response)
    scoped = [
        c
        for c in (_rescript_cookie(c, session_id, max_age=max_age) for c in raw_cookies)
        if _cookie_name_allowed(c)
    ]
    if not scoped:
        raise NekoLoginNoCookieError("neko login returned no NEKO_SESSION cookie")
    return NekoLoginResult(cookies=scoped, token=token)


def neko_login(
    session_id: str,
    password: str,
    *,
    port: int = 8080,
    http_base: str | None = None,
    session_max_age_seconds: int | None = None,
    startup_timeout: float = NEKO_LOGIN_STARTUP_TIMEOUT_SECONDS,
    client: httpx.Client | None = None,
) -> NekoLoginResult:
    if http_base:
        base = http_base if http_base.endswith("/") else f"{http_base}/"
    else:
        base = neko_container_base(session_id, port=port)

    owned = client is None
    http = client or httpx.Client(timeout=15.0)
    deadline = time.monotonic() + float(startup_timeout)
    delay = 0.25
    last_exc: Exception | None = None
    last_health: int | None = None
    last_health_url = urljoin(base, "health")
    try:
        while True:
            try:
                health, health_url = _neko_health_probe(http, base)
                last_health = health
                last_health_url = health_url
                if health != 200:
                    raise httpx.ConnectError("neko health not ready")
                return _login_once(
                    session_id,
                    password,
                    base=base,
                    http=http,
                    max_age=session_max_age_seconds,
                )
            except NekoLoginNoCookieError:
                raise
            except NEKO_LOGIN_RETRYABLE_EXC as exc:
                last_exc = exc
                logger.debug(
                    "neko login waiting session=%s url=%s err=%s",
                    session_id,
                    last_health_url,
                    type(exc).__name__,
                )
            except httpx.HTTPError as exc:
                logger.warning(
                    "neko login transport failed session=%s url=%s err=%s",
                    session_id,
                    last_health_url,
                    type(exc).__name__,
                )
                raise
            if time.monotonic() >= deadline:
                if last_exc is not None:
                    logger.warning(
                        "neko login gave up session=%s url=%s last_health=%s last_error=%s",
                        session_id,
                        last_health_url,
                        last_health,
                        f"{type(last_exc).__name__}: {last_exc}",
                    )
                    raise last_exc
                logger.warning(
                    "neko login gave up session=%s url=%s last_health=%s",
                    session_id,
                    last_health_url,
                    last_health,
                )
                raise NekoLoginError(
                    f"neko login timed out waiting for health "
                    f"(url={last_health_url}, last_health={last_health})"
                )
            time.sleep(delay)
            delay = min(delay * 1.5, 2.0)
    finally:
        if owned:
            http.close()


_SESSION_SECURITY_HEADERS = {
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def apply_session_security_headers(response: Any) -> None:
    for key, value in _SESSION_SECURITY_HEADERS.items():
        response.headers[key] = value
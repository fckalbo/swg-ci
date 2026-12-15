"""Env for Goblin control. Public bind is validated; max sessions cannot exceed 100."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict
from pydantic_settings.sources import DotEnvSettingsSource

from .appliance import is_appliance_env, product_ceiling
from .bind import AMASTAN_LAB_IPS, WILDCARD_BINDS, validate_appliance_public_ip, validate_bind_ip
from .network import SESSION_BRIDGE_NAME, validate_session_subnet
from .turn import mint_turn_credential

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PRODUCT_MAX = 100
_APPLIANCE_MAX = 10


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore", case_sensitive=False)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        env_file = (os.environ.get("GOBLIN_ENV_FILE") or "").strip()
        if env_file:
            path = Path(env_file)
            if path.is_file():
                return (
                    init_settings,
                    env_settings,
                    DotEnvSettingsSource(settings_cls, env_file=path),
                    file_secret_settings,
                )
        return init_settings, env_settings, dotenv_settings, file_secret_settings

    goblin_bind_ip: str
    goblin_operator_token: str
    goblin_hop_token: str = Field(default="")
    goblin_max_sessions: int = Field(default=10)
    goblin_http_port: int = Field(default=8088)
    goblin_https_port: int = Field(default=443)
    goblin_proxy_enabled: bool = Field(default=False)
    goblin_proxy_ip: str = Field(default="172.30.0.2")
    goblin_proxy_network: str = Field(default="goblin-proxy")
    goblin_proxy_network_subnet: str = Field(default="172.31.0.0/30")
    goblin_proxy_admin_socket: Path = Field(default=_REPO_ROOT / "run" / "caddy-admin.sock")
    goblin_control_socket: Path = Field(default=_REPO_ROOT / "run" / "control.sock")
    goblin_proxy_routes_dir: Path = Field(default=_REPO_ROOT / "deploy" / "routes")
    goblin_ticket_ttl_seconds: int = Field(default=120)
    goblin_ticket_pepper: str = Field(default="")
    goblin_tls_cert: Path | None = Field(default=None)
    goblin_tls_key: Path | None = Field(default=None)
    goblin_tls_ca: Path | None = Field(default=None)
    goblin_turn_url: str = Field(default="")
    goblin_turn_secret: str = Field(default="")
    goblin_turn_user: str = Field(default="")
    goblin_turn_pass: str = Field(default="")
    goblin_version: str = Field(default="")
    goblin_in_container: bool = Field(default=False)
    goblin_db_path: Path = Field(default=_REPO_ROOT / "data" / "sessions.db")
    goblin_catalog_path: Path = Field(default=_REPO_ROOT / "catalog" / "images.json")
    goblin_session_http_base: int = Field(default=9000)
    goblin_session_udp_base: int = Field(default=52000)
    goblin_reaper_seconds: int = Field(default=5)
    goblin_ram_reserve_mib: int = Field(default=1024)
    goblin_firefox_limit_mib: int = Field(default=2560)
    goblin_chromium_limit_mib: int = Field(default=2560)
    goblin_state_dir: Path = Field(default=_REPO_ROOT / "var")
    goblin_firefox_mib: int | None = Field(default=None)
    goblin_chromium_mib: int | None = Field(default=None)
    goblin_session_cpus: float = Field(default=1.5)
    goblin_session_pids: int = Field(default=1024)
    goblin_cpu_overcommit: float = Field(default=2.0)
    goblin_session_network: str = Field(default="goblin-sessions")
    goblin_session_subnet: str = Field(default="172.30.0.0/24")
    goblin_session_bridge: str = Field(default=SESSION_BRIDGE_NAME)
    goblin_require_session_firewall: bool = Field(default=True)
    goblin_default_ttl_minutes: int = Field(default=30)
    goblin_max_ttl_minutes: int = Field(default=240)
    goblin_enable_tor: bool = Field(default=False)
    goblin_sandbox: str = Field(default="docker")
    # W4-RB: runc (default) or runsc. runsc refuses start when missing — never downgrades.
    goblin_session_runtime: str = Field(default="runc")
    goblin_audit_path: Path = Field(default=_REPO_ROOT / "data" / "audit.jsonl")
    goblin_require_digest: bool = Field(default=True)
    goblin_appliance: bool = Field(default=False)
    goblin_public_ip: str = Field(default="")
    goblin_public_port: int = Field(default=4443)
    goblin_mgmt_ip: str = Field(default="")
    # SWG data-plane address:80 used as the locked Firefox HTTP proxy (W3-R2 F-018).
    goblin_data_proxy_ip: str = Field(default="")
    goblin_gateway_reserve_mib: int = Field(default=12288)
    goblin_licence_max_sessions: int | None = Field(default=None)
    goblin_runner_socket: Path = Field(default=_REPO_ROOT / "run" / "goblin" / "runner.sock")
    goblin_firewall_status_path: Path = Field(default=Path("/run/goblin/firewall.status"))
    goblin_firewall_status_max_age: int = Field(default=900)
    goblin_internal_block_subnets: str = Field(default="")
    goblin_appliance_host_ips: str = Field(default="")
    goblin_hop_bind: str = Field(default="0.0.0.0")
    goblin_hop_control_ip: str = Field(default="")
    goblin_hop_proxy_ip: str = Field(default="")
    goblin_hop_subnet: str = Field(default="172.31.1.0/28")
    goblin_control_sessions_ip: str = Field(default="")
    goblin_owner_key: str = Field(default="")
    goblin_proxy_container: str = Field(default="goblin-proxy")
    goblin_turn_port: int = Field(default=3478)
    goblin_turn_relay_port_min: int = Field(default=49160)
    goblin_turn_relay_port_max: int = Field(default=49200)
    goblin_firewall_host_dir: Path = Field(default=Path("/run/goblin-fw"))
    goblin_firewall_chain_prefix: str = Field(default="GOBLIN-SESSIONS")
    goblin_runner_socket_gid: int = Field(default=10010)
    goblin_control_uid: int = Field(default=10001)
    goblin_session_ip_range: str = Field(default="")
    goblin_docker_gid: int = Field(default=0)
    goblin_instance_id: str = Field(default="")

    @field_validator("goblin_bind_ip")
    @classmethod
    def _bind(cls, v: str) -> str:
        appliance = is_appliance_env()
        if appliance:
            mgmt = (os.environ.get("GOBLIN_MGMT_IP") or os.environ.get("SWG_MGMT_IP") or "").strip()
            return validate_bind_ip(v, appliance=True, mgmt_ip=mgmt or None)
        return validate_bind_ip(v)

    @field_validator("goblin_session_subnet")
    @classmethod
    def _session_subnet(cls, v: str) -> str:
        return validate_session_subnet(v)

    @field_validator("goblin_max_sessions")
    @classmethod
    def _cap(cls, v: int) -> int:
        n = int(v)
        if n < 1:
            raise ValueError("GOBLIN_MAX_SESSIONS must be >= 1")
        ceiling = _APPLIANCE_MAX if is_appliance_env() else _PRODUCT_MAX
        return min(ceiling, n)

    @field_validator("goblin_public_ip")
    @classmethod
    def _public_ip(cls, v: str) -> str:
        raw = (v or "").strip()
        if not raw:
            return ""
        mgmt = (os.environ.get("GOBLIN_MGMT_IP") or os.environ.get("SWG_MGMT_IP") or "").strip()
        return validate_appliance_public_ip(raw, mgmt_ip=mgmt or None)

    @field_validator("goblin_operator_token")
    @classmethod
    def _token(cls, v: str) -> str:
        t = (v or "").strip()
        if len(t) < 16:
            raise ValueError("GOBLIN_OPERATOR_TOKEN must be at least 16 characters")
        return t

    @field_validator("goblin_hop_token")
    @classmethod
    def _hop(cls, v: str) -> str:
        t = (v or "").strip()
        if t and len(t) < 16:
            raise ValueError("GOBLIN_HOP_TOKEN must be empty or at least 16 characters")
        return t

    @field_validator("goblin_sandbox")
    @classmethod
    def _sandbox(cls, v: str) -> str:
        s = (v or "docker").strip().lower()
        if s not in {"docker", "microvm"}:
            raise ValueError("GOBLIN_SANDBOX must be docker or microvm")
        return s

    @field_validator("goblin_session_runtime")
    @classmethod
    def _session_runtime(cls, v: str) -> str:
        from .session_runtime import configured_session_runtime

        return configured_session_runtime((v or "").strip() or None)

    @field_validator("goblin_tls_cert", "goblin_tls_key", "goblin_tls_ca", mode="before")
    @classmethod
    def _empty_path(cls, v: object) -> object:
        if v is None:
            return None
        if isinstance(v, str) and not v.strip():
            return None
        return v

    @field_validator("goblin_turn_url")
    @classmethod
    def _turn(cls, v: str) -> str:
        raw = (v or "").strip()
        if not raw:
            return ""
        host = _turn_host(raw)
        if not host or host in WILDCARD_BINDS or host in AMASTAN_LAB_IPS:
            raise ValueError("GOBLIN_TURN_URL must use GOBLIN_BIND_IP, not 0.0.0.0 or Amastan .78/.79")
        return raw

    @model_validator(mode="after")
    def _appliance_mode(self) -> Settings:
        env_appliance = is_appliance_env()
        if env_appliance:
            self.goblin_appliance = True
        if not (self.goblin_data_proxy_ip or "").strip():
            data = (os.environ.get("SWG_DATA_IP") or "").strip()
            if data:
                self.goblin_data_proxy_ip = data
        if self.goblin_appliance:
            self.goblin_enable_tor = False
            if not (self.goblin_public_ip or "").strip():
                self.goblin_public_ip = self.goblin_bind_ip
            if self.goblin_max_sessions > _APPLIANCE_MAX:
                logger.warning(
                    "GOBLIN_MAX_SESSIONS=%s above appliance ceiling %s; clamping",
                    self.goblin_max_sessions,
                    _APPLIANCE_MAX,
                )
                self.goblin_max_sessions = min(self.goblin_max_sessions, _APPLIANCE_MAX)
            self.goblin_runner_socket = Path(self.goblin_runner_socket)
            status_dir = Path(self.goblin_firewall_host_dir)
            self.goblin_firewall_status_path = status_dir / "firewall.status"
            owner = (self.goblin_owner_key or "").strip()
            if len(owner) < 32:
                raise ValueError("GOBLIN_OWNER_KEY must be at least 32 characters in appliance mode")
            if not (self.goblin_hop_control_ip or "").strip():
                raise ValueError("GOBLIN_HOP_CONTROL_IP is required in appliance mode")
            if not (self.goblin_control_sessions_ip or "").strip():
                raise ValueError("GOBLIN_CONTROL_SESSIONS_IP is required in appliance mode")
            if int(self.goblin_docker_gid) <= 0:
                raise ValueError("GOBLIN_DOCKER_GID is required in appliance mode")
            if not (self.goblin_session_ip_range or "").strip():
                raise ValueError("GOBLIN_SESSION_IP_RANGE is required in appliance mode")
            from .appliance_network import validate_session_ip_layout

            validate_session_ip_layout(
                subnet=self.goblin_session_subnet,
                ip_range=self.goblin_session_ip_range,
                proxy_ip=self.goblin_proxy_ip,
                control_sessions_ip=self.goblin_control_sessions_ip,
            )
            if self.goblin_proxy_enabled:
                hop_proxy = (self.goblin_hop_proxy_ip or "").strip()
                if not hop_proxy:
                    raise ValueError("GOBLIN_HOP_PROXY_IP is required when proxy is enabled in appliance mode")
                from .appliance_network import validate_hop_proxy_ip

                validate_hop_proxy_ip(
                    hop_subnet=self.goblin_hop_subnet,
                    hop_control_ip=self.goblin_hop_control_ip,
                    hop_proxy_ip=hop_proxy,
                )
            pub = self.public_bind_ip
            if (self.goblin_turn_secret or "").strip() and not (self.goblin_turn_url or "").strip():
                self.goblin_turn_url = f"turn:{pub}:{int(self.goblin_turn_port)}"
        return self

    @model_validator(mode="after")
    def _limits_fallback(self) -> Settings:
        if self.goblin_firefox_mib is not None:
            logger.warning(
                "GOBLIN_FIREFOX_MIB is deprecated; use GOBLIN_FIREFOX_LIMIT_MIB (reservation equals limit)"
            )
            self.goblin_firefox_limit_mib = int(self.goblin_firefox_mib)
        if self.goblin_chromium_mib is not None:
            logger.warning(
                "GOBLIN_CHROMIUM_MIB is deprecated; use GOBLIN_CHROMIUM_LIMIT_MIB (reservation equals limit)"
            )
            self.goblin_chromium_limit_mib = int(self.goblin_chromium_mib)
        return self

    @model_validator(mode="after")
    def _db_parent(self) -> Settings:
        self.goblin_db_path = Path(self.goblin_db_path)
        self.goblin_catalog_path = Path(self.goblin_catalog_path)
        self.goblin_audit_path = Path(self.goblin_audit_path)
        if self.goblin_tls_cert:
            self.goblin_tls_cert = Path(self.goblin_tls_cert)
        if self.goblin_tls_key:
            self.goblin_tls_key = Path(self.goblin_tls_key)
        if self.goblin_tls_ca:
            self.goblin_tls_ca = Path(self.goblin_tls_ca)
        self.goblin_proxy_admin_socket = Path(self.goblin_proxy_admin_socket)
        self.goblin_control_socket = Path(self.goblin_control_socket)
        self.goblin_proxy_routes_dir = Path(self.goblin_proxy_routes_dir)
        if self.goblin_proxy_enabled:
            from .network import validate_proxy_and_gateway_not_in_alloc, validate_proxy_ip

            validate_proxy_ip(self.goblin_session_subnet, self.goblin_proxy_ip)
            validate_proxy_and_gateway_not_in_alloc(
                self.goblin_session_subnet,
                self.goblin_proxy_ip,
            )
        if self.goblin_proxy_enabled and not self.tls_configured:
            raise ValueError("GOBLIN_PROXY_ENABLED requires GOBLIN_TLS_CERT and GOBLIN_TLS_KEY for Caddy")
        if bool(self.goblin_tls_cert) != bool(self.goblin_tls_key):
            raise ValueError("GOBLIN_TLS_CERT and GOBLIN_TLS_KEY must both be set or both empty")
        secret = (self.goblin_turn_secret or "").strip()
        if self.goblin_turn_url:
            if len(secret) < 16:
                raise ValueError("GOBLIN_TURN_SECRET (>=16 chars) is required when GOBLIN_TURN_URL is set")
            self.goblin_turn_secret = secret
        if not self.goblin_version:
            ver_file = _REPO_ROOT / "VERSION"
            if ver_file.is_file():
                self.goblin_version = ver_file.read_text(encoding="utf-8").strip()
        self.goblin_state_dir = Path(self.goblin_state_dir)
        return self

    @property
    def goblin_start_url_cache(self) -> Path:
        return self.goblin_state_dir / "start-url-overlays"

    @property
    def listen_host(self) -> str:
        if self.goblin_appliance:
            return (self.goblin_hop_control_ip or "").strip()
        if self.goblin_in_container:
            return "0.0.0.0"
        return self.goblin_bind_ip

    @property
    def product_max_sessions(self) -> int:
        return product_ceiling(self)

    @property
    def public_bind_ip(self) -> str:
        if self.goblin_appliance and (self.goblin_public_ip or "").strip():
            return self.goblin_public_ip.strip()
        return self.goblin_bind_ip

    @property
    def public_https_port(self) -> int:
        if self.goblin_appliance:
            return int(self.goblin_public_port)
        return int(self.goblin_https_port)

    @property
    def firewall_extra_block_cidrs(self) -> tuple[str, ...]:
        raw = (self.goblin_internal_block_subnets or "").strip()
        extra = [x.strip() for x in raw.split(",") if x.strip()]
        if self.goblin_appliance:
            hop = (self.goblin_hop_subnet or "").strip()
            if hop:
                extra.append(hop)
        return tuple(extra)

    @property
    def firewall_block_host_ips(self) -> tuple[str, ...]:
        raw = (self.goblin_appliance_host_ips or "").strip()
        extra = [x.strip() for x in raw.split(",") if x.strip()]
        if self.goblin_appliance:
            ctrl = (self.goblin_control_sessions_ip or "").strip()
            if ctrl:
                extra.append(ctrl)
        return tuple(extra)

    def admission_reserve_mib(self) -> int:
        return int(self.goblin_ram_reserve_mib)

    @property
    def tls_configured(self) -> bool:
        return bool(self.goblin_tls_cert) and bool(self.goblin_tls_key)

    @property
    def tls_enabled(self) -> bool:
        if not self.tls_configured:
            return False
        cert = self.goblin_tls_cert
        key = self.goblin_tls_key
        assert cert is not None and key is not None
        return Path(cert).is_file() and Path(key).is_file()

    @property
    def session_scheme(self) -> str:
        if self.goblin_proxy_enabled:
            return "https"
        return "https" if self.tls_enabled else "http"

    @property
    def ticket_pepper(self) -> str:
        p = (self.goblin_ticket_pepper or "").strip()
        if p:
            return p
        return self.goblin_operator_token

    def connect_url_for(self, session_id: str, *, ticket: str | None = None, http_port: int | None = None) -> str:
        if self.goblin_proxy_enabled:
            from .tickets import append_connect_ticket

            port = int(self.public_https_port)
            host = self.public_bind_ip
            port_s = "" if port == 443 else f":{port}"
            base = f"https://{host}{port_s}/s/{session_id}/"
            if ticket:
                return append_connect_ticket(base, ticket)
            return base
        port = int(http_port or self.goblin_session_http_base)
        scheme = self.session_scheme
        return f"{scheme}://{self.goblin_bind_ip}:{port}/"

    def ram_limit_mib(self, ram_class: str) -> int:
        cls = (ram_class or "firefox").strip().lower()
        if cls in {"chromium", "chrome", "brave"}:
            return int(self.goblin_chromium_limit_mib)
        return int(self.goblin_firefox_limit_mib)

    @property
    def turn_enabled(self) -> bool:
        return bool((self.goblin_turn_url or "").strip())

    def ice_servers_json(
        self,
        *,
        session_id: str | None = None,
        ttl_seconds: int | None = None,
    ) -> str | None:
        url = (self.goblin_turn_url or "").strip()
        if not url:
            return None
        if session_id and ttl_seconds is not None and self.goblin_turn_secret:
            user, cred = mint_turn_credential(
                self.goblin_turn_secret,
                session_id,
                ttl_seconds=int(ttl_seconds),
            )
            return json.dumps([{"urls": [url], "username": user, "credential": cred}])
        if self.goblin_turn_user and self.goblin_turn_pass:
            return json.dumps(
                [
                    {
                        "urls": [url],
                        "username": self.goblin_turn_user,
                        "credential": self.goblin_turn_pass,
                    }
                ]
            )
        return None


def _turn_host(url: str) -> str:
    raw = (url or "").strip()
    lower = raw.lower()
    for prefix in ("turns:", "turn:", "stuns:", "stun:"):
        if lower.startswith(prefix):
            rest = raw[len(prefix) :].split("?", 1)[0]
            if rest.startswith("["):
                end = rest.find("]")
                return rest[1:end].strip().lower() if end > 1 else ""
            if rest.count(":") == 1:
                return rest.rsplit(":", 1)[0].strip().lower()
            return rest.strip().lower()
    parsed = urlparse(raw)
    return (parsed.hostname or "").strip().lower()


def ensure_state_layout(settings: Settings) -> None:
    """Create state dirs for control runtime (not used by firewall-only CLI)."""
    for d in (settings.goblin_state_dir, settings.goblin_state_dir / "start-url-overlays"):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)


def load_settings() -> Settings:
    return Settings()

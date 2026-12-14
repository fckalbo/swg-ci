"""Pydantic contracts for appliance host network and client gateway profile APIs."""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

_INTERFACE_NAME_PATTERN = r"^[a-zA-Z0-9:._-]{2,20}$"
_UPSTREAM_PROXY_HOST_PATTERN = r"^[a-zA-Z0-9.-]{2,255}$"
_HOSTNAME_OR_IP_PATTERN = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,62}[a-zA-Z0-9])?$|^[a-zA-Z0-9._-]{2,253}$"
)
_GATEWAY_HOST_PC_LOCAL = (
    "gateway_host must be the appliance data address staff PCs use, not loopback, "
    "unspecified, link-local, multicast, or localhost"
)
_STRICT_IPV4_QUAD = re.compile(r"^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$")
_LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")


def _label_numeric_or_hex_like(label: str) -> bool:
    if re.fullmatch(r"\d+", label):
        return True
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", label):
        return True
    if re.fullmatch(r"0[0-7]+", label):
        return True
    return False


def _looks_like_ipv4_literal(host: str) -> bool:
    if "." not in host:
        return bool(re.fullmatch(r"\d{1,10}", host)) or bool(re.fullmatch(r"0x[0-9a-fA-F]+", host, re.I))
    labels = host.split(".")
    return bool(labels) and all(_label_numeric_or_hex_like(label) for label in labels)


def _parse_strict_ipv4_quad(host: str) -> ipaddress.IPv4Address | None:
    if not _STRICT_IPV4_QUAD.match(host):
        return None
    try:
        return ipaddress.IPv4Address(host)
    except ValueError:
        return None


def _parse_gateway_ipv6_literal(host: str) -> ipaddress.IPv6Address | None:
    if ":" not in host:
        return None
    try:
        return ipaddress.IPv6Address(host)
    except ValueError:
        return None


_GATEWAY_HOST_MANAGEMENT = (
    "gateway_host is the management address (SWG_MGMT_IP): staff PCs use the data address as their "
    "proxy; management and data stay separate roles"
)


def _ipv4_or_none(raw: object) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(raw or "").strip())
    except ValueError:
        return None


def is_management_ipv4(ip: ipaddress.IPv4Address) -> bool:
    """Is ``ip`` this appliance's management address (SWG_MGMT_IP), kept apart from data (finding 19)?

    Same rule as appeal_base.host_verdict: only when the management address is known and is not
    also the data address. Read at call time from config (never a hard-coded address).
    """
    from .. import config

    mgmt = _ipv4_or_none(getattr(config, "SWG_MGMT_IP", ""))
    if mgmt is None or mgmt == _ipv4_or_none(getattr(config, "SWG_DATA_IP", "")):
        return False
    return ip == mgmt


def validate_operator_gateway_host(value: str) -> str:
    """Reject addresses that mean the PC itself (F-087 / P2) or the management address (finding 19).

    DNS names are accepted without resolution."""
    host = value.strip()
    if not host:
        raise ValueError("gateway_host required")
    if any(ch in host for ch in (";", "&", "|", "$", "`", "(", ")", "<", ">", "\n", "\r")):
        raise ValueError("gateway_host contains disallowed characters")
    # `host.` is the same host written as an absolute name: judge and store one spelling, so a
    # trailing dot can never carry an address past the checks below (127.0.0.1.). An empty label
    # (10..0.1, .host, host..) is not a host at all.
    if host.endswith("."):
        host = host[:-1]
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError("gateway_host must be a valid IPv4/IPv6 address or hostname")
    if host.lower() == "localhost":
        raise ValueError(_GATEWAY_HOST_PC_LOCAL)
    if _looks_like_ipv4_literal(host):
        ip = _parse_strict_ipv4_quad(host)
        if ip is None:
            raise ValueError(
                "gateway_host must be a dotted IPv4 address of four decimal numbers without leading zeros"
            )
        if ip in _LOOPBACK_V4 or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
            raise ValueError(_GATEWAY_HOST_PC_LOCAL)
        if is_management_ipv4(ip):
            raise ValueError(_GATEWAY_HOST_MANAGEMENT)
        return host
    ipv6 = _parse_gateway_ipv6_literal(host)
    if ipv6 is not None:
        check = ipv6.ipv4_mapped if ipv6.ipv4_mapped is not None else ipv6
        if check.is_loopback or check.is_unspecified or check.is_link_local or check.is_multicast:
            raise ValueError(_GATEWAY_HOST_PC_LOCAL)
        if isinstance(check, ipaddress.IPv4Address) and is_management_ipv4(check):
            raise ValueError(_GATEWAY_HOST_MANAGEMENT)
        return host
    if not _HOSTNAME_OR_IP_PATTERN.match(host):
        raise ValueError("gateway_host must be a valid IPv4/IPv6 address or hostname")
    return host


class HostInterfaceIpv4Config(BaseModel):
    """Static IPv4 assignment for a host NIC (prefix length, not dotted mask)."""

    address: ipaddress.IPv4Address
    prefix_length: Annotated[int, Field(ge=1, le=32)]
    gateway: ipaddress.IPv4Address | None = None


class HostInterfaceIpv6Config(BaseModel):
    """Static IPv6 assignment for a host NIC."""

    address: ipaddress.IPv6Address
    prefix_length: Annotated[int, Field(ge=1, le=128)]
    gateway: ipaddress.IPv6Address | None = None


class HostInterfacePutRequest(BaseModel):
    """Desired host interface configuration (validated before host-agent apply in Phase 2+)."""

    interface: str = Field(..., pattern=_INTERFACE_NAME_PATTERN)
    dhcp4: bool = False
    dhcp6: bool = False
    ipv4: HostInterfaceIpv4Config | None = None
    ipv6: HostInterfaceIpv6Config | None = None

    @model_validator(mode="after")
    def static_ipv4_requires_fields(self) -> HostInterfacePutRequest:
        if not self.dhcp4 and self.ipv4 is None:
            raise ValueError("static IPv4 requires ipv4 block when dhcp4 is false")
        return self


class HostInterfaceStatusResponse(BaseModel):
    """Read-only host interface snapshot from the privileged host agent."""

    interface: str
    dhcp4: bool = False
    dhcp6: bool = False
    ipv4: HostInterfaceIpv4Config | None = None
    ipv4s: list[HostInterfaceIpv4Config] = Field(default_factory=list)
    ipv6: HostInterfaceIpv6Config | None = None
    agent_reachable: bool = True
    source: str = "host-agent"


class NetworkCapabilitiesResponse(BaseModel):
    """Appliance mode feature flags exposed to the admin console."""

    host_network_manageable: bool
    appliance_mode: bool
    host_agent_socket: str
    setup_required: bool = False
    network_state: str | None = None


class ClientGatewayPutRequest(BaseModel):
    """Operator-published client proxy endpoint (PAC / GPO / browser settings)."""

    gateway_host: str = Field(..., min_length=1, max_length=253)
    http_port: Annotated[int, Field(default=80, ge=1, le=65535)]
    https_port: Annotated[int, Field(default=443, ge=1, le=65535)]
    bypass_list: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1", "*.local"])
    upstream_parent_proxy_host: Optional[str] = Field(None, pattern=_UPSTREAM_PROXY_HOST_PATTERN)
    upstream_parent_proxy_port: Optional[int] = Field(None, ge=1, le=65535)
    control_plane_url: Optional[str] = Field(None, max_length=512)

    @field_validator("upstream_parent_proxy_host")
    @classmethod
    def validate_upstream_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        host = value.strip()
        if not host:
            return None
        if any(ch in host for ch in (";", "&", "|", "$", "`", "(", ")", "<", ">", "\n", "\r", " ")):
            raise ValueError("upstream_parent_proxy_host contains disallowed characters")
        return host

    @model_validator(mode="after")
    def upstream_proxy_pair(self) -> ClientGatewayPutRequest:
        has_host = bool(self.upstream_parent_proxy_host)
        has_port = self.upstream_parent_proxy_port is not None
        if has_host != has_port:
            raise ValueError("upstream parent proxy requires both host and port")
        return self

    @field_validator("gateway_host")
    @classmethod
    def validate_gateway_host(cls, value: str) -> str:
        return validate_operator_gateway_host(value)

    @field_validator("control_plane_url")
    @classmethod
    def validate_control_plane_url_field(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip().rstrip("/")
        if not text:
            return ""
        from ..control_plane_url import validate_control_plane_url

        normalized, reason = validate_control_plane_url(text)
        if reason:
            raise ValueError(f"control_plane_url rejected ({reason})")
        return normalized

    @field_validator("bypass_list")
    @classmethod
    def validate_bypass_list(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            item = str(raw).strip()
            if not item:
                continue
            if any(ch in item for ch in (";", "&", "|", "$", "`", "\n", "\r")):
                raise ValueError(f"bypass entry contains disallowed characters: {item!r}")
            out.append(item)
        return out


class ClientGatewayResponse(BaseModel):
    """Persisted client gateway profile from Redis."""

    gateway_host: str
    http_port: int
    https_port: int
    bypass_list: list[str]
    upstream_parent_proxy_host: str | None = None
    upstream_parent_proxy_port: int | None = None
    control_plane_url: str | None = None
    updated_at: str | None = None
    suggested_gateway_host: str | None = None


NetworkState = Literal["FACTORY", "BOOTSTRAP", "PROVISIONING", "CONFIGURED", "LOCKED"]


class StaticRoute(BaseModel):
    to: str
    via: ipaddress.IPv4Address

    @field_validator("to")
    @classmethod
    def validate_route_dest(cls, value: str) -> str:
        dest = value.strip()
        if dest in ("0.0.0.0/0", "default"):
            raise ValueError("default route not allowed on data interface")
        ipaddress.ip_network(dest, strict=False)
        return dest


class InterfaceDesiredConfig(BaseModel):
    interface: str = Field(..., pattern=_INTERFACE_NAME_PATTERN)
    dhcp4: bool = False
    ipv4: HostInterfaceIpv4Config | None = None
    dns: list[str] = Field(default_factory=list)

    @field_validator("dns")
    @classmethod
    def validate_dns_servers(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            item = str(raw).strip()
            if not item:
                continue
            if any(ch in item for ch in (";", "&", "|", "$", "`", "(", ")", "<", ">", "\n", "\r", " ")):
                raise ValueError("dns server contains disallowed characters")
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise ValueError(f"dns must be IPv4/IPv6 address: {item!r}") from exc
            out.append(item)
        return out

    @model_validator(mode="after")
    def static_ipv4_requires_fields(self) -> InterfaceDesiredConfig:
        if not self.dhcp4 and self.ipv4 is None:
            raise ValueError("static IPv4 requires ipv4 block when dhcp4 is false")
        return self


class DataInterfaceDesiredConfig(InterfaceDesiredConfig):
    enabled: bool = True
    routes: list[StaticRoute] = Field(default_factory=list)


PlaneIsolationMode = Literal["isolated", "linked"]


class NetworkDesiredDocument(BaseModel):
    """Dual-NIC production network intent (persisted by host-agent)."""

    schema_version: Annotated[int, Field(ge=1, le=2)] = 2
    management: InterfaceDesiredConfig
    data: DataInterfaceDesiredConfig | None = None
    # Default linked: v1 documents and single-NIC labs must keep working.
    # Isolated is the production recommendation when two NICs exist (UI/CLI set it).
    plane_isolation: PlaneIsolationMode = "linked"

    @model_validator(mode="before")
    @classmethod
    def migrate_v1_isolation(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        if "plane_isolation" in data:
            return data
        ver = data.get("schema_version")
        try:
            version = int(ver) if ver is not None else 1
        except (TypeError, ValueError):
            version = 1
        # Missing field on v1 files → linked. New v2 constructors omit schema_version
        # and stay at the field default (linked) unless the caller sets isolated.
        if version < 2:
            data = {**data, "plane_isolation": "linked"}
        return data

    @model_validator(mode="after")
    def mgmt_gateway_required(self) -> NetworkDesiredDocument:
        mgmt = self.management
        if not mgmt.dhcp4 and mgmt.ipv4 and mgmt.ipv4.gateway is None:
            raise ValueError("management static config requires ipv4.gateway")
        self.schema_version = 2
        return self

    @model_validator(mode="after")
    def distinct_interfaces(self) -> NetworkDesiredDocument:
        if self.data and self.data.enabled and self.data.interface == self.management.interface:
            raise ValueError("management and data must use distinct interfaces")
        return self

    @model_validator(mode="after")
    def isolated_requires_distinct_data_nic(self) -> NetworkDesiredDocument:
        if self.plane_isolation != "isolated":
            return self
        if not (self.data and self.data.enabled):
            raise ValueError("Isolated requires a distinct data interface")
        if self.data.interface == self.management.interface:
            raise ValueError("Isolated requires distinct management and data interfaces")
        return self


class PlaneIsolationView(BaseModel):
    """Operator-facing isolation snapshot (roles, not hardcoded IPs)."""

    mode: PlaneIsolationMode
    can_isolate: bool
    cannot_isolate_reason: str | None = None
    management_interface: str | None = None
    data_interface: str | None = None
    data_enabled: bool = False
    management_address: str | None = None
    data_address: str | None = None
    management_prefixes: list[str] = Field(default_factory=list)
    source: str = "none"


class NetworkStatusResponse(BaseModel):
    state: NetworkState
    setup_required: bool
    trial_active: bool = False
    trial_timeout_seconds: int | None = None
    trial_started_at: str | None = None
    desired_present: bool = False
    applied_present: bool = False
    last_error: str | None = None
    agent_reachable: bool = True


class InterfaceSummary(BaseModel):
    name: str
    mac: str | None = None
    operstate: str | None = None

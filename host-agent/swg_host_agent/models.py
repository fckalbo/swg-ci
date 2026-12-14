"""Pydantic models for host-agent network intent (mirrors sidecar contracts)."""

from __future__ import annotations

import ipaddress
from typing import Annotated, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

_INTERFACE_NAME_PATTERN = r"^[a-zA-Z0-9:._-]{2,20}$"
NetworkState = Literal["FACTORY", "BOOTSTRAP", "PROVISIONING", "CONFIGURED", "LOCKED"]


class HostInterfaceIpv4Config(BaseModel):
    address: ipaddress.IPv4Address
    prefix_length: Annotated[int, Field(ge=1, le=32)]
    gateway: ipaddress.IPv4Address | None = None


class StaticRoute(BaseModel):
    to: str
    via: ipaddress.IPv4Address

    @field_validator("to")
    @classmethod
    def validate_route_dest(cls, value: str) -> str:
        dest = value.strip()
        if dest in ("0.0.0.0/0", "default"):
            raise ValueError("default route not allowed on data interface")
        try:
            ipaddress.ip_network(dest, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid route destination: {dest}") from exc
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
    def static_requires_ipv4(self) -> InterfaceDesiredConfig:
        if not self.dhcp4 and self.ipv4 is None:
            raise ValueError("static interface requires ipv4 when dhcp4 is false")
        return self


class DataInterfaceDesiredConfig(InterfaceDesiredConfig):
    enabled: bool = True
    routes: list[StaticRoute] = Field(default_factory=list)


PlaneIsolationMode = Literal["isolated", "linked"]


class NetworkDesiredDocument(BaseModel):
    schema_version: Annotated[int, Field(ge=1, le=2)] = 2
    management: InterfaceDesiredConfig
    data: DataInterfaceDesiredConfig | None = None
    # Default linked so v1 documents and single-NIC labs keep working.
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
        if version < 2:
            data = {**data, "plane_isolation": "linked"}
        return data

    @model_validator(mode="after")
    def mgmt_gateway_required(self) -> NetworkDesiredDocument:
        mgmt = self.management
        if not mgmt.dhcp4 and mgmt.ipv4 and mgmt.ipv4.gateway is None:
            raise ValueError("management static config requires ipv4.gateway (default route)")
        self.schema_version = 2
        return self

    @model_validator(mode="after")
    def distinct_interfaces(self) -> NetworkDesiredDocument:
        if self.data and self.data.enabled:
            if self.data.interface == self.management.interface:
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


class NetworkStatusResponse(BaseModel):
    state: NetworkState
    setup_required: bool
    trial_active: bool = False
    trial_timeout_seconds: int | None = None
    trial_started_at: str | None = None
    desired_present: bool = False
    applied_present: bool = False
    last_error: str | None = None


class InterfaceSummary(BaseModel):
    name: str
    mac: str | None = None
    operstate: str | None = None


class ApplyResponse(BaseModel):
    status: str
    state: NetworkState
    trial_timeout_seconds: int
    staging_path: str


class ConfirmResponse(BaseModel):
    status: str
    state: NetworkState


class RollbackResponse(BaseModel):
    status: str
    state: NetworkState

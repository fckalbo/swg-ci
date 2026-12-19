"""Pydantic request/response models for classify, admin, and network APIs."""

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class DomainRequest(BaseModel):
    """Body for whitelist domain add/remove admin routes."""

    domain: str


class OverrideRequest(BaseModel):
    """Per-domain manual verdict override (allow, block, or rbi / Goblin hop isolation)."""

    url: str
    verdict: str


class OverrideRemoveRequest(BaseModel):
    """Remove a domain-level override entry."""

    url: str


class ClassifyRequest(BaseModel):
    """JSON body for ``POST /classify`` (Envoy Wasm filter)."""

    url: str = ""
    ja3_hash: str = ""
    method: str = ""
    jwt_token: Optional[str] = None
    channel: Literal["web", "email", "api"] = "web"
    client_ip: Optional[str] = None
    #: The browser's ``Accept-Language`` (W2-PF4): the block page is built in that language. Not
    #: validated here: a value the filter could not clean must never turn a block into a 400.
    accept_language: Optional[str] = None

    @field_validator("channel", mode="before")
    @classmethod
    def _normalize_channel(cls, v: object) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return "web"
        ch = str(v).strip().lower()
        if ch not in ("web", "email", "api"):
            raise ValueError("channel must be web, email, or api")
        return ch


class BlockPageRequest(BaseModel):
    """JSON body for ``POST /block-page``: a request the Wasm filter blocked itself (W2-PF4).

    ``decided_by`` and ``record_id`` are hints for the page (reason, reference); a value the page
    cannot use is replaced, never refused: the request is blocked either way.
    """

    url: str = Field("", max_length=8192)
    method: str = ""
    jwt_token: Optional[str] = None
    client_ip: Optional[str] = None
    accept_language: Optional[str] = None
    decided_by: Optional[str] = None
    record_id: Optional[str] = None


class TunnelAuditRequest(BaseModel):
    """Fire-and-forget HTTPS CONNECT tunnel audit from Envoy Wasm."""

    url: str = ""
    method: str = "CONNECT"
    ja3_hash: str = ""
    client_ip: Optional[str] = None
    verdict: str = "allow"


class ClassifyResponse(BaseModel):
    """Successful /classify JSON body. ``extra='allow'`` keeps occasional fields (e.g. ``triton_timeout``)."""

    model_config = ConfigDict(extra="allow")

    verdict: str
    score: float
    reason: Optional[str] = None
    block_html: Optional[str] = None
    redirect_url: Optional[str] = None
    override: Optional[bool] = None
    channel: Optional[str] = None


class AdminUserCreateRequest(BaseModel):
    """Create a console admin user with bcrypt-hashed password server-side."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=12, max_length=128)
    roles: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _password_policy(self):
        from ..password_policy import validate_password

        validate_password(self.password, self.username)
        return self


class AdminPasswordSetRequest(BaseModel):
    """Body for ``PUT /admin/users/{username}/password`` (bcrypt-hashed server-side)."""

    new_password: str = Field(..., min_length=12, max_length=128)


class TenantConfigRequest(BaseModel):
    """Per-tenant runtime policy overrides."""

    fail_open: bool | None = None


class LdapFederationRequest(BaseModel):
    """Payload for creating/updating Keycloak User Federation LDAP provider (realm-scoped)."""

    connection_url: str = Field(..., min_length=1, max_length=2048)
    bind_dn: str = Field(..., min_length=1, max_length=1024)
    bind_password: str = Field("", max_length=512)  # empty on update = leave existing secret in Keycloak
    users_dn: str = Field(..., min_length=1, max_length=1024)
    user_object_class: str = Field(default="inetOrgPerson", max_length=256)
    username_ldap_attribute: str = Field(default="uid", max_length=128)
    use_start_tls: bool = False
    # Where Keycloak looks for the directory groups that console roles can be mapped to (F4).
    # Empty = the domain root of users_dn (admin_keycloak_ldap.default_groups_dn).
    groups_dn: str = Field("", max_length=1024)

    @field_validator("groups_dn")
    @classmethod
    def _groups_dn_single_line_dn(cls, v: str) -> str:
        v = (v or "").strip()
        if not v:
            return ""
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise ValueError("groups_dn must be a single line")
        if "=" not in v:
            raise ValueError("groups_dn must be a distinguished name such as OU=Groups,DC=corp,DC=example")
        return v


class LdapTestRequest(BaseModel):
    """Ad-hoc LDAP bind/search probe (credentials are not persisted)."""

    connection_url: str = Field(..., min_length=1, max_length=2048)
    bind_dn: str = Field(..., min_length=1, max_length=1024)
    bind_password: str = Field(..., min_length=1, max_length=512)
    users_dn: str = Field(..., min_length=1, max_length=1024)
    user_object_class: str = Field(default="inetOrgPerson", max_length=256)
    use_start_tls: bool = False


class LdapLoginSmokeRequest(BaseModel):
    """PR19b: directory user password-grant smoke via Keycloak (not SSO/MFA replace)."""

    username: str = Field(..., min_length=1, max_length=256)
    password: str = Field(..., min_length=1, max_length=512)


class DnsResolversPutRequest(BaseModel):
    """Replace operator DNS resolver list (Redis + Envoy hook)."""

    resolvers: list[str] = Field(..., min_length=1, max_length=32)  # max 32 resolvers


class DnsVerifyRequest(BaseModel):
    """Hostname to resolve using configured resolvers (admin verify)."""

    hostname: str = Field(..., min_length=1, max_length=255)


class AppealIdRequest(BaseModel):
    """Appeal workflow identifier for admin status updates."""

    appeal_id: str = Field(..., min_length=1, max_length=32)


class ConfirmAiBlockRequest(BaseModel):
    """D13: admin confirms an AI block so Milvus may learn from the page embedding."""

    url: str = Field(..., min_length=1, max_length=2048)

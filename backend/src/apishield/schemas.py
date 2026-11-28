"""Pydantic v2 request/response schemas. Secrets are write-only and never serialised."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, HttpUrl, field_validator

from apishield.models.enums import AuthType, FindingStatus, Role, ScanStatus, TargetType

T = TypeVar("T")


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class PageOut(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


# ---------- auth ----------
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    full_name: str = Field("", max_length=200)
    workspace_name: str = Field("My workspace", min_length=1, max_length=120)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token type, not a secret
    expires_in: int


class UserOut(ORM):
    id: str
    email: str
    full_name: str
    role: Role
    is_active: bool
    workspace_id: str
    created_at: datetime
    last_login_at: datetime | None


class UserCreateIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    full_name: str = Field("", max_length=200)
    role: Role = Role.ANALYST


class UserUpdateIn(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
    full_name: str | None = Field(None, max_length=200)


class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=256)


class APIKeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    expires_in_days: int | None = Field(None, ge=1, le=3650)


class APIKeyOut(ORM):
    id: str
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None


class APIKeyCreatedOut(APIKeyOut):
    key: str = Field(description="Shown once. Store it securely.")


# ---------- targets ----------
class ScopeFields(BaseModel):
    allowed_hosts: list[str] | None = Field(None, max_length=50)
    allowed_ports: list[int] | None = Field(None, max_length=20)
    allowed_paths: list[str] | None = Field(None, max_length=100)
    denied_paths: list[str] | None = Field(None, max_length=100)
    allowed_methods: list[str] | None = None
    max_requests: int | None = Field(None, ge=1, le=20000)
    max_concurrency: int | None = Field(None, ge=1, le=20)
    request_timeout: float | None = Field(None, ge=1, le=120)
    max_duration_seconds: int | None = Field(None, ge=10, le=14400)
    rate_limit_rps: float | None = Field(None, ge=0.1, le=100)
    lab_mode: bool | None = None

    @field_validator("allowed_ports")
    @classmethod
    def _ports(cls, v: list[int] | None) -> list[int] | None:
        if v and any(not 1 <= p <= 65535 for p in v):
            raise ValueError("Ports must be 1-65535")
        return v

    @field_validator("allowed_methods")
    @classmethod
    def _methods(cls, v: list[str] | None) -> list[str] | None:
        allowed = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"}
        if v is not None:
            v = [m.upper() for m in v]
            if not set(v) <= allowed:
                raise ValueError(f"Methods must be among {sorted(allowed)}")
        return v

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, v: list[str] | None) -> list[str] | None:
        if v is not None:
            for h in v:
                if not h or len(h) > 253 or any(c in h for c in "/:@ \\"):
                    raise ValueError(f"Invalid host pattern {h!r} (hostname or *.domain only)")
                if h.strip() in ("*", "*.*"):
                    raise ValueError("A bare wildcard host is not allowed")
        return v


class TargetIn(ScopeFields):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=5000)
    base_url: HttpUrl
    target_type: TargetType = TargetType.BASE_URL
    environment: str = Field("development", max_length=40)
    default_headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("default_headers")
    @classmethod
    def _headers(cls, v: dict[str, str]) -> dict[str, str]:
        for k in v:
            if k.lower() in ("authorization", "cookie", "x-api-key", "host"):
                raise ValueError(f"Put credentials in an authentication profile, not header {k}")
            if "\r" in k or "\n" in k or "\r" in v[k] or "\n" in v[k]:
                raise ValueError("Header names/values may not contain newlines")
        return v


class TargetUpdateIn(ScopeFields):
    name: str | None = Field(None, min_length=1, max_length=120)
    description: str | None = Field(None, max_length=5000)
    base_url: HttpUrl | None = None
    environment: str | None = Field(None, max_length=40)
    enabled: bool | None = None
    default_headers: dict[str, str] | None = None


class AuthorizationIn(BaseModel):
    confirm: Literal[True] = Field(description="Must be true: you own or are authorized to "
                                               "test this target.")
    authorized_by: str = Field(min_length=2, max_length=200,
                               description="Person/organisation granting permission")
    statement: str = Field(min_length=10, max_length=5000)
    valid_until: datetime | None = None


class AuthorizationOut(ORM):
    id: str
    authorized_by: str
    statement: str
    scope_snapshot: dict[str, Any]
    valid_until: datetime | None
    revoked_at: datetime | None
    created_at: datetime
    confirmed_by_id: str | None


class TargetOut(ORM):
    id: str
    name: str
    description: str
    base_url: str
    target_type: str
    environment: str
    enabled: bool
    default_headers: dict[str, str]
    allowed_hosts: list[str]
    allowed_ports: list[int]
    allowed_paths: list[str]
    denied_paths: list[str]
    allowed_methods: list[str]
    max_requests: int
    max_concurrency: int
    request_timeout: float
    max_duration_seconds: int
    rate_limit_rps: float
    lab_mode: bool
    spec_format: str | None
    spec_title: str | None
    spec_version: str | None
    spec_servers: list[str]
    created_at: datetime
    updated_at: datetime
    authorized: bool = False
    authorization_current: bool = False
    endpoint_count: int = 0
    open_findings: int = 0
    last_scan_at: datetime | None = None


class AuthProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    role_label: str = Field("user", max_length=60)
    privilege_level: int = Field(1, ge=0, le=2)
    auth_type: AuthType
    header_name: str | None = Field(None, max_length=120)
    location: Literal["header", "query"] = "header"
    secret: str | None = Field(None, max_length=16384, description="Write-only")
    username: str | None = Field(None, max_length=256, description="Basic auth only")
    is_default: bool = False


class AuthProfileUpdateIn(BaseModel):
    role_label: str | None = Field(None, max_length=60)
    privilege_level: int | None = Field(None, ge=0, le=2)
    header_name: str | None = Field(None, max_length=120)
    secret: str | None = Field(None, max_length=16384, description="Rotates the credential")
    username: str | None = Field(None, max_length=256)
    is_default: bool | None = None


class AuthProfileOut(ORM):
    id: str
    name: str
    role_label: str
    privilege_level: int
    auth_type: str
    header_name: str | None
    location: str
    secret_hint: str
    has_secret: bool = False
    is_default: bool
    rotated_at: datetime | None
    created_at: datetime


class EndpointIn(BaseModel):
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(min_length=1, max_length=1024, pattern=r"^/")
    name: str = Field("", max_length=300)
    summary: str = Field("", max_length=2000)
    parameters: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    headers: dict[str, str] = Field(default_factory=dict)
    request_body: str | None = Field(None, max_length=100000)
    requires_auth: bool | None = None
    expected_status: int | None = Field(None, ge=100, le=599)
    tags: list[str] = Field(default_factory=list, max_length=20)


class EndpointOut(ORM):
    id: str
    method: str
    path: str
    name: str
    summary: str
    operation_id: str | None
    tags: list[str]
    parameters: list[dict[str, Any]]
    request_body: dict[str, Any] | None
    responses: dict[str, Any]
    requires_auth: bool | None
    deprecated: bool
    source: str
    example_headers: dict[str, str]
    example_body: str | None
    expected_status: int | None
    finding_count: int = 0
    last_tested_at: datetime | None = None


class ImportIn(BaseModel):
    content: str = Field(min_length=2)
    format: Literal["auto", "openapi", "swagger", "postman"] = "auto"
    replace: bool = False


class ImportOut(BaseModel):
    format: str
    title: str
    version: str
    servers: list[str]
    imported: int
    updated: int
    warnings: list[str]


# ---------- scans ----------
class ScanIn(BaseModel):
    target_id: str
    profile: str = "standard"
    categories: list[str] | None = None
    auth_profile_ids: list[str] | None = None
    intrusive_confirmed: bool = False
    ssrf_callback_url: HttpUrl | None = None
    object_ids: dict[str, dict[str, str]] = Field(default_factory=dict)
    sensitive_flows: list[str] = Field(default_factory=list, max_length=50)


class ScanOut(ORM):
    id: str
    target_id: str
    profile_slug: str
    categories: list[str]
    status: ScanStatus
    progress: float
    current_step: str
    intrusive_confirmed: bool
    cancel_requested: bool
    created_at: datetime
    queued_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    requests_made: int
    requests_blocked: int
    endpoints_tested: int
    findings_count: int
    security_score: int | None
    source: str
    target_name: str | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)


class ScanLogOut(ORM):
    id: str
    created_at: datetime
    level: str
    message: str


class ScanProfileIn(BaseModel):
    slug: str = Field(min_length=2, max_length=60, pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=2000)
    base_level: Literal["passive", "standard", "comprehensive"] = "standard"
    categories: list[str] = Field(min_length=1)


class ScanProfileOut(BaseModel):
    slug: str
    name: str
    description: str
    level: str
    categories: list[str]
    intrusive: bool
    builtin: bool


class ScannerOut(BaseModel):
    id: str
    name: str
    category: str
    owasp: str | None
    min_profile: str
    intrusive: bool
    description: str


# ---------- findings ----------
class EvidenceOut(ORM):
    id: str
    scan_id: str | None
    created_at: datetime
    label: str
    request_method: str | None
    request_url: str | None
    request_headers: dict[str, str]
    request_body: str | None
    response_status: int | None
    response_headers: dict[str, str]
    response_excerpt: str | None
    elapsed_ms: float | None
    observation: str
    data: dict[str, Any]


class HistoryOut(ORM):
    id: str
    created_at: datetime
    action: str
    from_status: str | None
    to_status: str | None
    note: str
    actor_id: str | None
    scan_id: str | None
    actor_email: str | None = None


class FindingOut(ORM):
    id: str
    target_id: str
    endpoint_id: str | None
    first_scan_id: str | None
    last_scan_id: str | None
    assignee_id: str | None
    rule_id: str
    title: str
    category: str
    owasp: str | None
    severity: str
    confidence: str
    status: FindingStatus
    method: str | None
    url: str
    path: str
    parameter: str | None
    occurrences: int
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    target_name: str | None = None


class FindingDetailOut(FindingOut):
    description: str
    impact: str
    reproduction: list[str]
    remediation: str
    references: list[str]
    cwe: str | None
    cvss_vector: str | None
    cvss_score: float | None
    evidence: list[EvidenceOut]
    history: list[HistoryOut]


class FindingStatusIn(BaseModel):
    status: FindingStatus
    note: str = Field("", max_length=5000)


class FindingNoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


class FindingAssignIn(BaseModel):
    assignee_id: str | None


class FindingCvssIn(BaseModel):
    vector: str | None = Field(None, max_length=100,
                               pattern=r"^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/"
                                       r"S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$")


# ---------- reports ----------
class ReportIn(BaseModel):
    scan_id: str
    format: Literal["html", "json", "pdf"] = "html"
    redaction: Literal["standard", "strict"] = "standard"
    include_evidence: bool = True
    title: str | None = Field(None, max_length=300)


class ReportOut(ORM):
    id: str
    scan_id: str
    title: str
    format: str
    redaction: str
    include_evidence: bool
    size_bytes: int
    sha256: str
    created_at: datetime


# ---------- integrations / settings ----------
class IntegrationIn(BaseModel):
    kind: Literal["github_actions", "webhook"]
    name: str = Field(min_length=1, max_length=120)
    config: dict[str, Any] = Field(default_factory=dict)
    secret: str | None = Field(None, max_length=4096)


class IntegrationOut(ORM):
    id: str
    kind: str
    name: str
    enabled: bool
    config: dict[str, Any]
    has_secret: bool = False
    created_at: datetime


class SettingsOut(BaseModel):
    theme: Literal["dark", "light"]
    ai_consent: bool
    preferences: dict[str, Any]


class SettingsIn(BaseModel):
    theme: Literal["dark", "light"] | None = None
    ai_consent: bool | None = None
    preferences: dict[str, Any] | None = None


class ExplainIn(BaseModel):
    use_ai: bool = False
    consent: bool = False
    include_evidence: bool = False


class ExplanationOut(BaseModel):
    source: Literal["deterministic", "ai"]
    provider: str | None = None
    model: str | None = None
    ai_generated: bool
    summary: str
    impact: str
    remediation: str
    false_positive_notes: str
    developer_guidance: str
    warnings: list[str] = Field(default_factory=list)


class AuditOut(ORM):
    id: str
    created_at: datetime
    action: str
    resource_type: str
    resource_id: str | None
    actor_id: str | None
    ip_address: str | None
    details: dict[str, Any]

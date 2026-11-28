"""Typed response models (unknown fields from newer servers are ignored)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore")


class Page(_Model, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


class Target(_Model):
    id: str
    name: str
    base_url: str
    description: str = ""
    environment: str = "development"
    enabled: bool = True
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    denied_paths: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=list)
    max_requests: int = 500
    rate_limit_rps: float = 5.0
    lab_mode: bool = False
    authorized: bool = False
    authorization_current: bool = False
    endpoint_count: int = 0
    open_findings: int = 0
    created_at: datetime | None = None


class Authorization(_Model):
    id: str
    authorized_by: str
    statement: str
    valid_until: datetime | None = None
    revoked_at: datetime | None = None
    created_at: datetime


class AuthProfile(_Model):
    id: str
    name: str
    role_label: str
    privilege_level: int
    auth_type: str
    header_name: str | None = None
    secret_hint: str = ""
    has_secret: bool = False
    is_default: bool = False


class ImportResult(_Model):
    format: str
    title: str
    version: str
    servers: list[str]
    imported: int
    updated: int
    warnings: list[str] = Field(default_factory=list)


class Scan(_Model):
    id: str
    target_id: str
    profile_slug: str
    status: str
    progress: float = 0
    current_step: str = ""
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None
    requests_made: int = 0
    requests_blocked: int = 0
    findings_count: int = 0
    security_score: int | None = None
    target_name: str | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)

    @property
    def is_finished(self) -> bool:
        return self.status in ("completed", "failed", "cancelled")


class Evidence(_Model):
    label: str
    request_method: str | None = None
    request_url: str | None = None
    request_headers: dict[str, str] = Field(default_factory=dict)
    response_status: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_excerpt: str | None = None
    observation: str = ""


class Finding(_Model):
    id: str
    target_id: str
    rule_id: str
    title: str
    category: str
    owasp: str | None = None
    severity: str
    confidence: str
    status: str
    method: str | None = None
    path: str = ""
    parameter: str | None = None
    occurrences: int = 1
    first_seen_at: datetime
    last_seen_at: datetime
    target_name: str | None = None


class FindingDetail(Finding):
    description: str = ""
    impact: str = ""
    reproduction: list[str] = Field(default_factory=list)
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    cwe: str | None = None
    cvss_vector: str | None = None
    cvss_score: float | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    history: list[dict[str, Any]] = Field(default_factory=list)


class ScanResults(_Model):
    scan: Scan
    findings: list[Finding]


class Report(_Model):
    id: str
    scan_id: str
    title: str
    format: str
    redaction: str
    size_bytes: int
    sha256: str
    created_at: datetime

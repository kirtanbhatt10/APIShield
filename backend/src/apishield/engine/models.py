"""Engine-level data structures, independent of the database (shared by API, CLI and SDK)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from apishield.engine.http import Exchange
from apishield.models.enums import CATEGORY_OWASP, Category, Confidence, Severity
from apishield.security.redaction import redact_headers, redact_text, redact_url

EVIDENCE_BODY_LIMIT = 2000


@dataclass
class EndpointSpec:
    method: str
    path: str
    id: str | None = None
    name: str = ""
    summary: str = ""
    parameters: list[dict[str, Any]] = field(default_factory=list)
    request_body: dict[str, Any] | None = None
    responses: dict[str, Any] = field(default_factory=dict)
    security: list[dict[str, Any]] | None = None
    requires_auth: bool | None = None
    deprecated: bool = False
    tags: list[str] = field(default_factory=list)
    example_body: str | None = None
    example_headers: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    @property
    def path_params(self) -> list[str]:
        return re.findall(r"{([^}/]+)}", self.path)

    def params_in(self, location: str) -> list[dict[str, Any]]:
        return [p for p in self.parameters if p.get("in") == location]


@dataclass
class AuthContext:
    """An operator-supplied user context. ``secret`` is never logged or stored in evidence."""

    name: str
    role: str = "user"
    privilege: int = 1  # 0 anonymous, 1 regular, 2 privileged
    auth_type: str = "none"
    headers: dict[str, str] = field(default_factory=dict)
    query: dict[str, str] = field(default_factory=dict)
    secret: str | None = None  # raw token (for JWT inspection)
    secret_header: str | None = None  # header carrying the secret (to swap tokens)
    secret_prefix: str = ""  # e.g. "Bearer "

    @property
    def is_anonymous(self) -> bool:
        return self.auth_type == "none" or (not self.headers and not self.query)

    def with_secret(self, new_secret: str) -> AuthContext:
        """Same context but carrying a different credential (used for tamper tests)."""
        headers = dict(self.headers)
        query = dict(self.query)
        if self.secret_header:
            if self.secret_header in headers:
                headers[self.secret_header] = self.secret_prefix + new_secret
            elif self.secret_header in query:
                query[self.secret_header] = new_secret
        return AuthContext(self.name + ":tampered", self.role, self.privilege, self.auth_type,
                           headers, query, new_secret, self.secret_header, self.secret_prefix)


ANONYMOUS = AuthContext(name="anonymous", role="anonymous", privilege=0)


@dataclass
class EvidenceDraft:
    label: str
    request_method: str | None = None
    request_url: str | None = None
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    response_status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_excerpt: str | None = None
    elapsed_ms: float | None = None
    observation: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_exchange(cls, ex: Exchange, label: str, observation: str = "",
                      excerpt: str | None = None, **data: Any) -> EvidenceDraft:
        """Build *redacted* evidence. Secrets never leave this function unmasked."""
        body = excerpt if excerpt is not None else ex.text
        return cls(
            label=label,
            request_method=ex.method,
            request_url=redact_url(ex.url),
            request_headers=redact_headers(ex.request_headers),
            request_body=redact_text(ex.request_body, 1000) if ex.request_body else None,
            response_status=ex.status,
            response_headers=redact_headers(ex.headers),
            response_excerpt=redact_text(body, EVIDENCE_BODY_LIMIT) if body else None,
            elapsed_ms=ex.elapsed_ms,
            observation=redact_text(observation),
            data=data,
        )

    @classmethod
    def note(cls, label: str, observation: str, **data: Any) -> EvidenceDraft:
        return cls(label=label, observation=redact_text(observation), data=data)


@dataclass
class FindingDraft:
    rule_id: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence
    description: str
    remediation: str
    method: str | None = None
    path: str = ""
    url: str = ""
    parameter: str | None = None
    impact: str = ""
    reproduction: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    cwe: str | None = None
    evidence: list[EvidenceDraft] = field(default_factory=list)
    endpoint_id: str | None = None
    dedupe_key: str = ""  # extra discriminator (e.g. header name)
    detected_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def owasp(self) -> str | None:
        return CATEGORY_OWASP.get(self.category)

    @property
    def fingerprint(self) -> str:
        raw = "|".join([self.rule_id, (self.method or "").upper(), self.path,
                        self.parameter or "", self.dedupe_key])
        return hashlib.sha256(raw.encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        from dataclasses import asdict

        d = asdict(self)
        d["category"] = self.category.value
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["owasp"] = self.owasp
        d["fingerprint"] = self.fingerprint
        d["detected_at"] = self.detected_at.isoformat()
        d["url"] = redact_url(self.url) if self.url else ""
        return d


SEVERITY_WEIGHTS = {Severity.CRITICAL: 25, Severity.HIGH: 12, Severity.MEDIUM: 5,
                    Severity.LOW: 1.5, Severity.INFO: 0}
CONFIDENCE_FACTOR = {Confidence.CONFIRMED: 1.0, Confidence.HIGH: 0.9, Confidence.MEDIUM: 0.6,
                     Confidence.LOW: 0.3, Confidence.MANUAL: 0.2}


def security_score(findings: list[tuple[Severity, Confidence]]) -> int:
    """Documented 0-100 score: 100 minus confidence-weighted severity penalties (floor 0).

    See docs/SECURITY_RULES.md. Informational findings do not affect the score.
    """
    penalty = sum(SEVERITY_WEIGHTS[s] * CONFIDENCE_FACTOR[c] for s, c in findings)
    return max(0, round(100 - penalty))

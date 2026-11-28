"""Enumerations shared by models, schemas, the engine and reports."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"  # manage workspace, users, everything
    ANALYST = "analyst"  # manage targets, run scans, triage findings
    VIEWER = "viewer"  # read-only


class TargetType(StrEnum):
    BASE_URL = "base_url"
    OPENAPI = "openapi"
    SWAGGER = "swagger"
    POSTMAN = "postman"
    MANUAL = "manual"


class AuthType(StrEnum):
    NONE = "none"
    BEARER = "bearer"
    JWT = "jwt"
    API_KEY = "api_key"
    BASIC = "basic"
    OAUTH2 = "oauth2"
    CUSTOM_HEADER = "custom_header"


class ScanStatus(StrEnum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self]


SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    MANUAL = "needs_manual_verification"

    @property
    def rank(self) -> int:
        return {"confirmed": 4, "high": 3, "medium": 2, "low": 1,
                "needs_manual_verification": 0}[self.value]


class FindingStatus(StrEnum):
    NEW = "new"
    CONFIRMED = "confirmed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"
    IN_REMEDIATION = "in_remediation"
    RESOLVED = "resolved"
    REOPENED = "reopened"

    @property
    def is_open(self) -> bool:
        return self in (FindingStatus.NEW, FindingStatus.CONFIRMED,
                        FindingStatus.IN_REMEDIATION, FindingStatus.REOPENED)


# Allowed manual transitions. Automatic transitions (e.g. RESOLVED -> REOPENED when a scan
# sees the issue again) are performed by the findings service.
FINDING_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.NEW: {FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE,
                        FindingStatus.ACCEPTED_RISK, FindingStatus.IN_REMEDIATION,
                        FindingStatus.RESOLVED},
    FindingStatus.CONFIRMED: {FindingStatus.IN_REMEDIATION, FindingStatus.ACCEPTED_RISK,
                              FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE},
    FindingStatus.IN_REMEDIATION: {FindingStatus.RESOLVED, FindingStatus.ACCEPTED_RISK,
                                   FindingStatus.CONFIRMED},
    FindingStatus.ACCEPTED_RISK: {FindingStatus.REOPENED},
    FindingStatus.FALSE_POSITIVE: {FindingStatus.REOPENED},
    FindingStatus.RESOLVED: {FindingStatus.REOPENED},
    FindingStatus.REOPENED: {FindingStatus.CONFIRMED, FindingStatus.IN_REMEDIATION,
                             FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE,
                             FindingStatus.ACCEPTED_RISK},
}


class Category(StrEnum):
    """Scanner categories. ``owasp`` maps to the OWASP API Security Top 10 — 2023 edition."""

    BOLA = "bola"
    AUTHENTICATION = "authentication"
    PROPERTY_AUTHZ = "property_authorization"
    RESOURCE_CONSUMPTION = "resource_consumption"
    FUNCTION_AUTHZ = "function_authorization"
    BUSINESS_FLOWS = "business_flows"
    SSRF = "ssrf"
    MISCONFIGURATION = "misconfiguration"
    INVENTORY = "inventory"
    UNSAFE_CONSUMPTION = "unsafe_consumption"
    INJECTION = "injection"
    INFORMATION_DISCLOSURE = "information_disclosure"
    TRANSPORT = "transport"
    CORS = "cors"
    HTTP_SECURITY = "http_security"


OWASP_API_2023: dict[str, str] = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

CATEGORY_OWASP: dict[Category, str | None] = {
    Category.BOLA: "API1:2023",
    Category.AUTHENTICATION: "API2:2023",
    Category.PROPERTY_AUTHZ: "API3:2023",
    Category.RESOURCE_CONSUMPTION: "API4:2023",
    Category.FUNCTION_AUTHZ: "API5:2023",
    Category.BUSINESS_FLOWS: "API6:2023",
    Category.SSRF: "API7:2023",
    Category.MISCONFIGURATION: "API8:2023",
    Category.INVENTORY: "API9:2023",
    Category.UNSAFE_CONSUMPTION: "API10:2023",
    Category.INJECTION: None,
    Category.INFORMATION_DISCLOSURE: "API8:2023",
    Category.TRANSPORT: "API8:2023",
    Category.CORS: "API8:2023",
    Category.HTTP_SECURITY: "API8:2023",
}

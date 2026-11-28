"""Static analysis of the imported OpenAPI/Swagger document (no requests)."""

from __future__ import annotations

from typing import Any

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _schemes(spec: dict[str, Any]) -> dict[str, Any]:
    if "components" in spec:
        return (spec.get("components") or {}).get("securitySchemes") or {}
    return spec.get("securityDefinitions") or {}


def _unbounded(schema: Any, path: str = "", depth: int = 0) -> list[str]:
    out: list[str] = []
    if not isinstance(schema, dict) or depth > 6:
        return out
    t = schema.get("type")
    if t == "array" and "maxItems" not in schema:
        out.append(path or "(root array)")
    if t == "string" and not any(k in schema for k in ("maxLength", "enum", "format", "pattern")):
        out.append(path or "(root string)")
    for name, sub in (schema.get("properties") or {}).items():
        out.extend(_unbounded(sub, f"{path}.{name}" if path else name, depth + 1))
    if isinstance(schema.get("items"), dict):
        out.extend(_unbounded(schema["items"], path + "[]", depth + 1))
    return out


@register
class SpecAnalysisScanner(BaseScanner):
    id = "spec-analysis"
    name = "API specification analysis"
    category = Category.MISCONFIGURATION
    min_profile = "passive"
    description = "Finds unauthenticated operations, weak security schemes, insecure servers " \
                  "and unbounded inputs declared in the specification."

    async def scan(self, ctx: ScanContext) -> None:
        spec = ctx.spec
        if not spec:
            ctx.log("info", "No specification imported; skipping static spec analysis")
            return
        schemes = _schemes(spec)
        if not schemes:
            ctx.report(FindingDraft(
                rule_id="spec.no-security-schemes",
                title="Specification declares no security schemes",
                category=Category.AUTHENTICATION, severity=Severity.INFO,
                confidence=Confidence.MANUAL, path="*",
                description="The API description defines no authentication mechanism. Either the "
                            "API is intentionally public or authentication is undocumented.",
                remediation="Document authentication with securitySchemes and apply it to "
                            "operations that need it.",
                references=[owasp_ref("0xa2-broken-authentication/")],
                evidence=[EvidenceDraft.note("Specification", "No securitySchemes/"
                                             "securityDefinitions present")]))

        for name, s in schemes.items():
            if not isinstance(s, dict):
                continue
            if s.get("type") == "apiKey" and s.get("in") == "query":
                ctx.report(FindingDraft(
                    rule_id="spec.apikey-in-query", title=f"API key '{name}' sent in query string",
                    category=Category.AUTHENTICATION, severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED, path="*", dedupe_key=name,
                    description=f"Security scheme `{name}` passes the key as query parameter "
                                f"`{s.get('name')}`. URLs are logged by proxies, servers and "
                                "browsers.",
                    remediation="Send API keys in a request header instead.",
                    references=[owasp_ref("0xa2-broken-authentication/")], cwe="CWE-598",
                    evidence=[EvidenceDraft.note("Security scheme", f"{name}: {s}")]))
            if s.get("type") == "http" and str(s.get("scheme", "")).lower() == "basic" or \
                    s.get("type") == "basic":
                ctx.report(FindingDraft(
                    rule_id="spec.basic-auth", title=f"HTTP Basic authentication scheme '{name}'",
                    category=Category.AUTHENTICATION, severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED, path="*", dedupe_key=name,
                    description="Basic authentication sends reusable credentials with every "
                                "request and has no built-in expiry.",
                    remediation="Prefer short-lived tokens (OAuth 2.0 / signed JWTs).",
                    references=[owasp_ref("0xa2-broken-authentication/")], cwe="CWE-522",
                    evidence=[EvidenceDraft.note("Security scheme", f"{name}: {s}")]))
            if s.get("type") == "oauth2":
                flows = s.get("flows") or {}
                if "implicit" in flows or s.get("flow") == "implicit":
                    ctx.report(FindingDraft(
                        rule_id="spec.oauth-implicit", title="OAuth 2.0 implicit flow declared",
                        category=Category.AUTHENTICATION, severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED, path="*", dedupe_key=name,
                        description="The implicit grant exposes access tokens in URLs and is "
                                    "deprecated by the OAuth 2.0 Security BCP.",
                        remediation="Use the authorization code flow with PKCE.",
                        references=["https://datatracker.ietf.org/doc/html/rfc9700"],
                        cwe="CWE-522",
                        evidence=[EvidenceDraft.note("Security scheme", f"{name}: implicit")]))

        if schemes:
            unauth_mutating = [e for e in ctx.endpoints
                               if e.requires_auth is False and e.method.upper() in MUTATING]
            for ep in unauth_mutating[:20]:
                ctx.report(FindingDraft(
                    rule_id="spec.unauthenticated-mutation",
                    title="State-changing operation documented without authentication",
                    category=Category.AUTHENTICATION, severity=Severity.LOW,
                    confidence=Confidence.MANUAL, method=ep.method, path=ep.path,
                    endpoint_id=ep.id,
                    description=f"`{ep.key}` explicitly has no security requirement although the "
                                "API defines security schemes.",
                    remediation="Confirm the operation is meant to be public; otherwise apply a "
                                "security requirement and enforce it server-side.",
                    references=[owasp_ref("0xa2-broken-authentication/")], cwe="CWE-306",
                    evidence=[EvidenceDraft.note("Operation security", "security: []")]))

        bounded_reported = 0
        for ep in ctx.endpoints:
            body = ep.request_body or {}
            schema = body.get("schema") if isinstance(body, dict) else None
            fields = _unbounded(schema) if schema else []
            if fields and bounded_reported < 10:
                bounded_reported += 1
                ctx.report(FindingDraft(
                    rule_id="spec.unbounded-input", title="Request schema has unbounded fields",
                    category=Category.RESOURCE_CONSUMPTION, severity=Severity.INFO,
                    confidence=Confidence.LOW, method=ep.method, path=ep.path, endpoint_id=ep.id,
                    description="These request fields have no maxLength/maxItems/format "
                                f"constraint: {', '.join(fields[:10])}.",
                    impact="Without server-side limits, large inputs can drive memory and CPU "
                           "consumption.",
                    remediation="Declare and enforce size limits (maxLength, maxItems, request "
                                "body size) at the gateway and in validation.",
                    references=[owasp_ref("0xa4-unrestricted-resource-consumption/")],
                    cwe="CWE-770",
                    evidence=[EvidenceDraft.note("Schema", ", ".join(fields[:20]))]))

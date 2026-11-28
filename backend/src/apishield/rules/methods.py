"""Unnecessary HTTP methods (TRACE) and advertised methods."""

from __future__ import annotations

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EndpointSpec, EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref

MARKER = "X-APIShield-Trace-Probe"


@register
class HttpMethodsScanner(BaseScanner):
    id = "http-methods"
    name = "HTTP methods"
    category = Category.MISCONFIGURATION
    min_profile = "passive"
    description = "Detects TRACE echo and undocumented methods advertised by OPTIONS."

    async def scan(self, ctx: ScanContext) -> None:
        ep = (ctx.safe_endpoints(("GET",)) or [EndpointSpec("GET", "/")])[0]
        if "TRACE" in ctx.client.guard.policy.allowed_methods:
            ex = await ctx.send(ep, None, method="TRACE", headers={MARKER: "1"}, cache=False)
            if ex.ok and MARKER.lower() in ex.text.lower():
                ctx.report(FindingDraft(
                    rule_id="methods.trace-enabled", title="HTTP TRACE method is enabled",
                    category=self.category, severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED, method="TRACE", path=ep.path, url=ex.url,
                    description="The server echoes TRACE requests, including request headers.",
                    impact="Can expose HttpOnly cookies or auth headers in cross-site tracing "
                           "attacks and reveals proxy-added headers.",
                    remediation="Disable TRACE at the web server / gateway.",
                    references=[owasp_ref("0xa8-security-misconfiguration/")], cwe="CWE-693",
                    evidence=[EvidenceDraft.from_exchange(ex, "TRACE echo")]))
        else:
            ctx.log("info", "TRACE not in allowed methods; skipping TRACE check")

        opt = await ctx.send(ep, None, method="OPTIONS", cache=False)
        allow = {m.strip().upper() for m in (opt.header("allow") or "").split(",") if m.strip()}
        documented = {e.method.upper() for e in ctx.endpoints if e.path == ep.path}
        extra = allow - documented - {"OPTIONS", "HEAD", "GET"}
        risky = extra & {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}
        if risky and ctx.spec is not None:
            ctx.report(FindingDraft(
                rule_id="methods.undocumented-allowed",
                title="Undocumented HTTP methods advertised",
                category=self.category, severity=Severity.INFO,
                confidence=Confidence.MEDIUM, method="OPTIONS", path=ep.path, url=opt.url,
                description=f"OPTIONS lists {sorted(risky)} for `{ep.path}`, which the API "
                            "specification does not document.",
                remediation="Only enable the methods each route needs; verify these methods are "
                            "intentionally exposed and protected.",
                references=[owasp_ref("0xa8-security-misconfiguration/")], cwe="CWE-749",
                evidence=[EvidenceDraft.from_exchange(opt, "OPTIONS response", excerpt="")]))

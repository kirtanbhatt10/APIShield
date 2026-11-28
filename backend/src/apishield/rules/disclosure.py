"""Information disclosure: stack traces, debug pages, internal paths, leaked secrets."""

from __future__ import annotations

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.http import Exchange
from apishield.engine.models import EndpointSpec, EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import INTERNAL_PATHS, SECRET_PATTERNS, STACK_TRACES, owasp_ref

REF = owasp_ref("0xa8-security-misconfiguration/")


@register
class InformationDisclosureScanner(BaseScanner):
    id = "information-disclosure"
    name = "Information disclosure"
    category = Category.INFORMATION_DISCLOSURE
    min_profile = "standard"
    description = "Inspects normal and error responses for stack traces, debug output, " \
                  "internal paths and secrets."

    async def scan(self, ctx: ScanContext) -> None:
        exchanges: list[tuple[EndpointSpec, Exchange, str]] = []
        auth = ctx.primary_auth
        for ep in ctx.safe_endpoints(("GET",))[:10]:
            exchanges.append((ep, await ctx.send(ep, auth), "normal response"))
        # Provoke error handling with malformed but harmless input.
        for ep in [e for e in ctx.endpoints if e.method.upper() in ("POST", "PUT", "PATCH")][:3]:
            if "POST" not in ctx.client.guard.policy.allowed_methods and ep.method == "POST":
                continue
            ex = await ctx.send(ep, auth, content='{"apishield": malformed', cache=False,
                                headers={"Content-Type": "application/json"})
            exchanges.append((ep, ex, "malformed JSON body"))
        probe = EndpointSpec("GET", "/apishield-nonexistent-" + "a1b2c3")
        exchanges.append((probe, await ctx.send(probe, auth), "unknown route"))
        for ep in ctx.safe_endpoints(("GET",)):
            if ep.path_params:
                url = ctx.url_for(ep, {p: "apishield'\"<>" for p in ep.path_params}, ctx=auth)
                exchanges.append((ep, await ctx.send(ep, auth, url=url), "invalid identifier"))
                break

        seen: set[str] = set()
        for ep, ex, how in exchanges:
            if ex.status is None or not ex.body:
                continue
            text = ex.text
            for pattern, label in STACK_TRACES:
                if pattern.search(text) and label not in seen:
                    seen.add(label)
                    ctx.report(FindingDraft(
                        rule_id="disclosure.stack-trace", title=f"{label} exposed in response",
                        category=self.category, severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED, method=ex.method, path=ep.path,
                        url=ex.url, endpoint_id=ep.id, dedupe_key=label,
                        description=f"A {how} returned HTTP {ex.status} containing a {label}.",
                        impact="Reveals code structure, library versions and file paths that "
                               "help attackers build exploits.",
                        remediation="Disable debug mode in production and return generic error "
                                    "bodies; log details server-side only.",
                        references=[REF], cwe="CWE-209",
                        evidence=[EvidenceDraft.from_exchange(ex, f"Response to {how}")]))
            m = INTERNAL_PATHS.search(text)
            if m and "path" not in seen:
                seen.add("path")
                ctx.report(FindingDraft(
                    rule_id="disclosure.internal-path", title="Internal file path disclosed",
                    category=self.category, severity=Severity.LOW,
                    confidence=Confidence.HIGH, method=ex.method, path=ep.path, url=ex.url,
                    endpoint_id=ep.id,
                    description=f"The {how} revealed the server path `{m.group(0)[:120]}`.",
                    remediation="Return generic error messages without file system details.",
                    references=[REF], cwe="CWE-200",
                    evidence=[EvidenceDraft.from_exchange(ex, f"Response to {how}")]))
            for pattern, label in SECRET_PATTERNS:
                if pattern.search(text) and ("secret:" + label) not in seen:
                    seen.add("secret:" + label)
                    ctx.report(FindingDraft(
                        rule_id="disclosure.secret-leak",
                        title=f"Potential secret in response: {label}",
                        category=self.category, severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM, method=ex.method, path=ep.path,
                        url=ex.url, endpoint_id=ep.id, dedupe_key=label,
                        description=f"A value matching the format of a {label} appears in the "
                                    f"{how}. It is redacted in the stored evidence. Confirm "
                                    "whether it is a live credential.",
                        impact="Leaked credentials can grant direct access to other systems.",
                        remediation="Rotate the credential immediately and remove it from "
                                    "responses and source.",
                        references=[REF], cwe="CWE-200",
                        evidence=[EvidenceDraft.from_exchange(ex, f"Response to {how}")]))

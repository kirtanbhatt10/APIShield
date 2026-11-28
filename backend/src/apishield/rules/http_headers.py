"""HTTP security headers, cookie attributes, cache behaviour and server banner disclosure."""

from __future__ import annotations

import re

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref, sample_responses

MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"


@register
class SecurityHeadersScanner(BaseScanner):
    id = "http-security-headers"
    name = "HTTP security headers"
    category = Category.HTTP_SECURITY
    min_profile = "passive"
    description = "Checks HSTS, nosniff, framing/CSP for HTML, cookies, caching and banners."

    async def scan(self, ctx: ScanContext) -> None:
        samples = await sample_responses(ctx)
        if not samples:
            ctx.log("warning", "No responses available for header analysis")
            return
        ep0, first = samples[0]
        https = first.url.lower().startswith("https://")

        def missing_everywhere(name: str) -> bool:
            return all(ex.header(name) is None for _, ex in samples)

        if https and missing_everywhere("strict-transport-security"):
            ctx.report(FindingDraft(
                rule_id="headers.hsts-missing", title="Strict-Transport-Security header missing",
                category=self.category, severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                description="No sampled HTTPS response sets HSTS, so browsers and HTTP clients "
                            "may be downgraded to plaintext HTTP on first contact.",
                impact="Enables SSL-stripping on networks an attacker controls.",
                remediation="Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` "
                            "on every HTTPS response.",
                url=first.url, path="*", method="GET",
                reproduction=[f"curl -sI {first.url}", "Observe there is no "
                              "Strict-Transport-Security header."],
                references=[MDN + "Strict-Transport-Security", OWASP_HEADERS],
                cwe="CWE-319",
                evidence=[EvidenceDraft.from_exchange(first, "Response without HSTS",
                                                      excerpt="")]))
        else:
            for _, ex in samples:
                hsts = ex.header("strict-transport-security")
                if hsts:
                    m = re.search(r"max-age=(\d+)", hsts)
                    if m and int(m.group(1)) < 15552000:
                        ctx.report(FindingDraft(
                            rule_id="headers.hsts-short", title="HSTS max-age is short",
                            category=self.category, severity=Severity.INFO,
                            confidence=Confidence.CONFIRMED,
                            description=f"HSTS max-age is {m.group(1)}s (under 180 days).",
                            remediation="Use a max-age of at least 15552000 (180 days), "
                                        "ideally 31536000.",
                            url=ex.url, path="*", method="GET",
                            references=[MDN + "Strict-Transport-Security"],
                            evidence=[EvidenceDraft.from_exchange(ex, "HSTS header", excerpt="")]))
                    break

        no_nosniff = [(ep, ex) for ep, ex in samples
                      if (ex.header("x-content-type-options") or "").lower() != "nosniff"]
        if no_nosniff and len(no_nosniff) == len(samples):
            ep, ex = no_nosniff[0]
            ctx.report(FindingDraft(
                rule_id="headers.nosniff-missing", title="X-Content-Type-Options: nosniff missing",
                category=self.category, severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                description="Responses do not set `X-Content-Type-Options: nosniff`; browsers may "
                            "MIME-sniff API responses and render them as active content.",
                remediation="Add `X-Content-Type-Options: nosniff` to all responses.",
                url=ex.url, path="*", method="GET",
                reproduction=[f"curl -sI {ex.url}"],
                references=[MDN + "X-Content-Type-Options", OWASP_HEADERS], cwe="CWE-693",
                evidence=[EvidenceDraft.from_exchange(ex, "Response headers", excerpt="")]))

        for ep, ex in samples:
            if ex.content_type == "text/html" and ex.ok:
                if not ex.header("content-security-policy") and not ex.header("x-frame-options"):
                    ctx.report(FindingDraft(
                        rule_id="headers.html-no-framing-protection",
                        title="HTML response without CSP or X-Frame-Options",
                        category=self.category, severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED, method=ep.method, path=ep.path,
                        url=ex.url,
                        description="An HTML page served by the API has neither a "
                                    "Content-Security-Policy nor X-Frame-Options header.",
                        impact="The page can be framed (clickjacking) and has no XSS mitigation.",
                        remediation="Set `Content-Security-Policy: frame-ancestors 'none'` (and a "
                                    "restrictive default-src) or `X-Frame-Options: DENY`.",
                        references=[MDN + "Content-Security-Policy"], cwe="CWE-1021",
                        evidence=[EvidenceDraft.from_exchange(ex, "HTML response", excerpt="")]))
                break

        # Banners
        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            for _, ex in samples:
                value = ex.header(name)
                if value and (name != "server" or re.search(r"\d", value)):
                    ctx.report(FindingDraft(
                        rule_id="headers.version-disclosure",
                        title=f"Software version disclosed in {name} header",
                        category=Category.INFORMATION_DISCLOSURE, severity=Severity.INFO,
                        confidence=Confidence.CONFIRMED, url=ex.url, path="*", method="GET",
                        dedupe_key=name,
                        description=f"The `{name}` header reveals `{value[:100]}`.",
                        impact="Helps attackers fingerprint the stack and pick known exploits.",
                        remediation=f"Remove or genericise the `{name}` header.",
                        references=[owasp_ref("0xa8-security-misconfiguration/")],
                        cwe="CWE-200",
                        evidence=[EvidenceDraft.from_exchange(ex, f"{name} header", excerpt="")]))
                    break

        # Cookies
        reported_cookies: set[str] = set()
        for _, ex in samples:
            for hname, value in ex.header_list:
                if hname != "set-cookie":
                    continue
                cookie = value.split("=", 1)[0].strip()
                attrs = value.lower()
                missing = [a for a, present in (("Secure", "secure" in attrs or not https),
                                                ("HttpOnly", "httponly" in attrs),
                                                ("SameSite", "samesite" in attrs)) if not present]
                if missing and cookie not in reported_cookies:
                    reported_cookies.add(cookie)
                    ctx.report(FindingDraft(
                        rule_id="headers.cookie-attributes",
                        title=f"Cookie '{cookie}' missing {', '.join(missing)}",
                        category=self.category,
                        severity=Severity.MEDIUM if "Secure" in missing else Severity.LOW,
                        confidence=Confidence.CONFIRMED, url=ex.url, path="*", method="GET",
                        dedupe_key=cookie,
                        description=f"`Set-Cookie: {cookie}` lacks: {', '.join(missing)}.",
                        impact="Session cookies may be sent over plaintext, read by scripts "
                               "(XSS), or attached to cross-site requests (CSRF).",
                        remediation="Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on "
                                    "session and authentication cookies.",
                        references=[MDN + "Set-Cookie"], cwe="CWE-614",
                        evidence=[EvidenceDraft.from_exchange(ex, "Set-Cookie", excerpt="")]))

        # Cache-Control on authenticated responses
        if ctx.authenticated:
            for ep, ex in samples:
                if not ex.ok or ex.content_type != "application/json":
                    continue
                cc = (ex.header("cache-control") or "").lower()
                if "no-store" not in cc and "private" not in cc:
                    ctx.report(FindingDraft(
                        rule_id="headers.cacheable-authenticated",
                        title="Authenticated API response may be cached",
                        category=Category.MISCONFIGURATION, severity=Severity.LOW,
                        confidence=Confidence.HIGH, method=ep.method, path=ep.path, url=ex.url,
                        description="An authenticated JSON response has no `Cache-Control: "
                                    f"no-store`/`private` directive (got `{cc or 'none'}`).",
                        impact="Shared caches or proxies could store and serve another user's "
                               "data.",
                        remediation="Send `Cache-Control: no-store` on responses containing "
                                    "user-specific or sensitive data.",
                        references=[MDN + "Cache-Control",
                                    owasp_ref("0xa8-security-misconfiguration/")],
                        cwe="CWE-524",
                        evidence=[EvidenceDraft.from_exchange(ex, "Authenticated response",
                                                              excerpt="")]))
                    break

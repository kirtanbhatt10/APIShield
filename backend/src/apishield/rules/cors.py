"""CORS policy analysis with contextual risk (credentials, reflection, null origin)."""

from __future__ import annotations

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EndpointSpec, EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref

PROBE_ORIGIN = "https://apishield-cors-probe.invalid"
REFS = ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        "https://portswigger.net/web-security/cors",
        owasp_ref("0xa8-security-misconfiguration/")]


@register
class CorsScanner(BaseScanner):
    id = "cors"
    name = "CORS configuration"
    category = Category.CORS
    min_profile = "passive"
    description = "Sends requests with untrusted Origin headers and evaluates the CORS response."

    async def scan(self, ctx: ScanContext) -> None:
        eps = ctx.safe_endpoints(("GET",))[:3] or [EndpointSpec("GET", "/")]
        auth = ctx.primary_auth
        seen: set[str] = set()
        for ep in eps:
            ex = await ctx.send(ep, auth, headers={"Origin": PROBE_ORIGIN})
            if ex.status is None:
                continue
            acao = ex.header("access-control-allow-origin")
            acac = (ex.header("access-control-allow-credentials") or "").lower() == "true"
            if acao == PROBE_ORIGIN and "reflect" not in seen:
                seen.add("reflect")
                sev = Severity.HIGH if acac else Severity.MEDIUM
                ctx.report(FindingDraft(
                    rule_id="cors.reflected-origin",
                    title="CORS reflects arbitrary Origin" + (" with credentials" if acac else ""),
                    category=self.category, severity=sev,
                    confidence=Confidence.CONFIRMED, method=ep.method, path=ep.path, url=ex.url,
                    description=f"The API echoed the untrusted origin `{PROBE_ORIGIN}` in "
                                "Access-Control-Allow-Origin"
                                + (" and allows credentials." if acac else "."),
                    impact=("Any website can make authenticated requests on behalf of a "
                            "logged-in user and read the responses." if acac else
                            "Any website can read responses to unauthenticated cross-origin "
                            "requests. Risk is limited unless the API relies on network position "
                            "or cookies."),
                    remediation="Validate the Origin against an explicit allowlist; never "
                                "reflect it. Only send Allow-Credentials for trusted origins.",
                    reproduction=[f"curl -sI -H 'Origin: {PROBE_ORIGIN}' {ex.url}",
                                  "Observe Access-Control-Allow-Origin equals the sent origin."],
                    references=REFS, cwe="CWE-942",
                    evidence=[EvidenceDraft.from_exchange(ex, "Response to untrusted Origin",
                                                          excerpt="")]))
            elif acao == "*" and "wildcard" not in seen:
                seen.add("wildcard")
                ctx.report(FindingDraft(
                    rule_id="cors.wildcard",
                    title="CORS allows any origin (wildcard)",
                    category=self.category,
                    severity=Severity.LOW if acac or ctx.authenticated else Severity.INFO,
                    confidence=Confidence.CONFIRMED, method=ep.method, path=ep.path, url=ex.url,
                    description="`Access-Control-Allow-Origin: *` is returned. Browsers do not "
                                "send cookies with wildcard CORS, so this is only a problem if "
                                "responses contain non-public data accessible without cookies "
                                "(e.g. from an internal network position).",
                    impact="Contextual: acceptable for public data APIs, risky for internal ones.",
                    remediation="Restrict allowed origins if the API serves non-public data.",
                    references=REFS, cwe="CWE-942",
                    evidence=[EvidenceDraft.from_exchange(ex, "Wildcard CORS", excerpt="")]))

            if "null" not in seen:
                ex_null = await ctx.send(ep, auth, headers={"Origin": "null"})
                if ex_null.header("access-control-allow-origin") == "null":
                    seen.add("null")
                    ctx.report(FindingDraft(
                        rule_id="cors.null-origin", title="CORS trusts the 'null' origin",
                        category=self.category,
                        severity=Severity.MEDIUM if (ex_null.header(
                            "access-control-allow-credentials") or "").lower() == "true"
                        else Severity.LOW,
                        confidence=Confidence.CONFIRMED, method=ep.method, path=ep.path,
                        url=ex_null.url,
                        description="`Origin: null` is accepted. Sandboxed iframes and local "
                                    "files send this origin, so any attacker can obtain it.",
                        remediation="Never allowlist the `null` origin.",
                        references=REFS, cwe="CWE-942",
                        evidence=[EvidenceDraft.from_exchange(ex_null, "Response to Origin: null",
                                                              excerpt="")]))

        # Preflight consistency on the first endpoint
        ep = eps[0]
        pre = await ctx.send(ep, None, method="OPTIONS", headers={
            "Origin": PROBE_ORIGIN, "Access-Control-Request-Method": "DELETE",
            "Access-Control-Request-Headers": "authorization"}, cache=False)
        allow_methods = (pre.header("access-control-allow-methods") or "")
        if pre.header("access-control-allow-origin") in (PROBE_ORIGIN, "*") and \
                ("DELETE" in allow_methods.upper() or allow_methods.strip() == "*"):
            ctx.report(FindingDraft(
                rule_id="cors.permissive-preflight",
                title="CORS preflight approves untrusted origin for state-changing methods",
                category=self.category, severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                method="OPTIONS", path=ep.path, url=pre.url,
                description=f"Preflight from `{PROBE_ORIGIN}` for DELETE with an Authorization "
                            f"header was approved (Allow-Methods: `{allow_methods}`).",
                remediation="Return CORS approval only for allowlisted origins and needed methods.",
                references=REFS, cwe="CWE-942",
                evidence=[EvidenceDraft.from_exchange(pre, "Preflight response", excerpt="")]))

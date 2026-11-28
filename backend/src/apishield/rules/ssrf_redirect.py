"""SSRF candidates (API7:2023), open redirects, and unsafe consumption signals (API10:2023)."""

from __future__ import annotations

import re
import secrets
from urllib.parse import urlsplit

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref

URL_PARAM = re.compile(r"(url|uri|link|href|src|source|callback|webhook|endpoint|fetch|feed|"
                       r"image|img|avatar|proxy|target|dest|destination|host|domain|site|import)",
                       re.I)
REDIRECT_PARAM = re.compile(r"^(redirect|redirect_?uri|redirect_?url|return|return_?to|"
                            r"return_?url|next|continue|goto|url|dest|destination|r|u)$", re.I)
EXTERNAL = "https://apishield-redirect-probe.invalid/landing"


@register
class SsrfScanner(BaseScanner):
    id = "ssrf"
    name = "Server-side request forgery"
    category = Category.SSRF
    min_profile = "standard"
    description = "Identifies URL-accepting parameters. With a configured operator-owned " \
                  "callback URL (comprehensive), sends a tagged callback for out-of-band review."

    async def scan(self, ctx: ScanContext) -> None:
        candidates = []
        for ep in ctx.endpoints:
            for p in ep.parameters:
                schema = p.get("schema") or {}
                if URL_PARAM.search(p.get("name", "")) or schema.get("format") in ("uri", "url"):
                    candidates.append((ep, p["name"], p.get("in", "query")))
            props = (((ep.request_body or {}).get("schema") or {}).get("properties") or {})
            for name, prop in props.items():
                if URL_PARAM.search(name) or (isinstance(prop, dict) and
                                              prop.get("format") in ("uri", "url")):
                    candidates.append((ep, name, "body"))
        callback = ctx.options.ssrf_callback_url
        for ep, name, loc in candidates[:10]:
            probe_note = ""
            ev = [EvidenceDraft.note("Parameter", f"{loc} parameter `{name}` on {ep.key}")]
            if callback and ctx.options.profile == "comprehensive" and loc == "query" \
                    and ep.method.upper() == "GET":
                token = secrets.token_hex(6)
                cb = f"{callback.rstrip('/')}/apishield-{token}"
                ex = await ctx.send(ep, ctx.primary_auth, params={name: cb}, cache=False)
                probe_note = (f" A tagged callback `{cb}` was sent; check your callback receiver "
                              f"for a request containing `apishield-{token}`.")
                ev.append(EvidenceDraft.from_exchange(ex, "Callback probe", token=token))
            ctx.report(FindingDraft(
                rule_id="ssrf.url-parameter", title="URL-accepting parameter (potential SSRF)",
                category=self.category, severity=Severity.INFO, confidence=Confidence.MANUAL,
                method=ep.method, path=ep.path, parameter=name, endpoint_id=ep.id,
                description=f"`{ep.key}` accepts a URL in `{name}`. If the server fetches it, "
                            "attackers may reach internal services or cloud metadata."
                            + probe_note,
                remediation="Fetch only allowlisted hosts/schemes, resolve and block "
                            "private/link-local addresses, disable redirects, and isolate the "
                            "fetcher from internal networks.",
                references=[owasp_ref("0xa7-server-side-request-forgery/"),
                            "https://cheatsheetseries.owasp.org/cheatsheets/"
                            "Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"],
                cwe="CWE-918", evidence=ev))


@register
class UnsafeConsumptionScanner(BaseScanner):
    id = "unsafe-consumption"
    name = "Unsafe consumption and redirects"
    category = Category.UNSAFE_CONSUMPTION
    min_profile = "standard"
    description = "Open redirects, insecure documented upstream servers and plaintext links."

    async def scan(self, ctx: ScanContext) -> None:
        for server in ctx.spec_servers:
            if server.lower().startswith("http://"):
                ctx.report(FindingDraft(
                    rule_id="unsafe.insecure-server-url",
                    title="Specification lists a plaintext HTTP server",
                    category=self.category, severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED, url=server, path="*",
                    dedupe_key=server,
                    description=f"`{server}` is documented as an API server. Clients and "
                                "integrations following the documentation will send data "
                                "unencrypted.",
                    remediation="Only document HTTPS servers.",
                    references=[owasp_ref("0xa10-unsafe-consumption-of-apis/")], cwe="CWE-319",
                    evidence=[EvidenceDraft.note("servers", server)]))

        for ep in ctx.safe_endpoints(("GET",)):
            for p in ep.params_in("query"):
                if not REDIRECT_PARAM.match(p.get("name", "")):
                    continue
                ex = await ctx.send(ep, ctx.primary_auth, params={p["name"]: EXTERNAL},
                                    cache=False)
                loc = ex.header("location") or ""
                if ex.status in (301, 302, 303, 307, 308) and \
                        urlsplit(loc).hostname == urlsplit(EXTERNAL).hostname:
                    ctx.report(FindingDraft(
                        rule_id="unsafe.open-redirect", title="Open redirect",
                        category=self.category, severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED, method=ep.method, path=ep.path,
                        url=ex.url, parameter=p["name"], endpoint_id=ep.id,
                        description=f"`{p['name']}` redirects to arbitrary external hosts "
                                    f"(Location: `{loc}`). The redirect was not followed.",
                        impact="Phishing via trusted domain; can leak OAuth codes/tokens when "
                               "used in redirect URIs.",
                        remediation="Redirect only to relative paths or an allowlist of hosts.",
                        reproduction=[f"curl -sI '{ex.url}'"],
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/"
                                    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
                        cwe="CWE-601",
                        evidence=[EvidenceDraft.from_exchange(ex, "Redirect response",
                                                              excerpt="")]))

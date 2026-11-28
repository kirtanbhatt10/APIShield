"""Broken authentication (API2:2023): missing auth, invalid/tampered tokens accepted, JWT config.

No brute force, credential stuffing or password guessing is ever attempted.
"""

from __future__ import annotations

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.http import Exchange
from apishield.engine.models import (
    ANONYMOUS,
    AuthContext,
    EndpointSpec,
    EvidenceDraft,
    FindingDraft,
)
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules import jwt_tools
from apishield.rules.common import is_auth_rejection, meaningful, owasp_ref, similar_bodies

REF = owasp_ref("0xa2-broken-authentication/")
JWT_REFS = [REF, "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
            "https://datatracker.ietf.org/doc/html/rfc8725"]
SEV = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW,
       "info": Severity.INFO}


@register
class AuthenticationScanner(BaseScanner):
    id = "authentication"
    name = "Authentication behaviour"
    category = Category.AUTHENTICATION
    min_profile = "standard"
    description = "Compares authenticated, anonymous, invalid-token and tampered-JWT requests."

    async def scan(self, ctx: ScanContext) -> None:
        auth = ctx.primary_auth
        if auth.secret and jwt_tools.looks_like_jwt(auth.secret):
            self._static_jwt(ctx, auth)

        candidates = [e for e in ctx.safe_endpoints(("GET",)) if e.requires_auth is not False]
        candidates.sort(key=lambda e: (e.requires_auth is not True, len(e.path_params)))
        candidates = candidates[:10]
        if not candidates:
            return
        tamper_done = False
        for ep in candidates:
            anon = await ctx.send(ep, ANONYMOUS)
            if auth.is_anonymous:
                if ep.requires_auth and meaningful(anon):
                    self._missing_auth(ctx, ep, anon, None, documented=True)
                continue
            authed = await ctx.send(ep, auth)
            if not meaningful(authed):
                continue
            if meaningful(anon) and similar_bodies(authed, anon):
                self._missing_auth(ctx, ep, anon, authed, documented=bool(ep.requires_auth))
                continue
            if not is_auth_rejection(anon):
                continue
            # Auth is enforced here, so tamper tests are meaningful.
            if not tamper_done and auth.secret and auth.secret_header:
                tamper_done = await self._tamper_tests(ctx, ep, auth, authed)

    def _missing_auth(self, ctx: ScanContext, ep: EndpointSpec, anon: Exchange,
                      authed: Exchange | None, documented: bool) -> None:
        if documented:
            sev, conf = Severity.HIGH, Confidence.HIGH
            why = "The specification marks this operation as requiring authentication"
        else:
            sev, conf = Severity.MEDIUM, Confidence.MANUAL
            why = "Authentication requirements are not documented for this operation"
        if authed is not None:
            obs = "The response without credentials is identical to the authenticated response."
        else:
            obs = "A request with no credentials returned data."
        ev = [EvidenceDraft.from_exchange(anon, "Request without credentials", obs)]
        if authed is not None:
            ev.append(EvidenceDraft.from_exchange(authed, "Authenticated request (for comparison)"))
        ctx.report(FindingDraft(
            rule_id="auth.missing-authentication",
            title="Endpoint returns data without authentication",
            category=self.category, severity=sev, confidence=conf, method=ep.method, path=ep.path,
            url=anon.url, endpoint_id=ep.id,
            description=f"{why}, but `{ep.key}` returned HTTP {anon.status} with data when no "
                        "credentials were sent. " + obs
                        + ("" if documented else " Confirm whether the data is meant to be "
                                                 "public."),
            impact="Anyone on the network can read this data without an account.",
            remediation="Enforce authentication in middleware for every protected route (deny "
                        "by default) and add a regression test.",
            reproduction=[f"curl -s -i {anon.url}", "Observe a 2xx response with data and no "
                                                    "credentials supplied."],
            references=[REF], cwe="CWE-306", evidence=ev))

    async def _tamper_tests(self, ctx: ScanContext, ep: EndpointSpec, auth: AuthContext,
                            authed: Exchange) -> bool:
        assert auth.secret is not None
        probes: list[tuple[str, str, str]] = [
            ("auth.invalid-token-accepted", "Invalid credential accepted",
             "apishield-invalid-credential-0000"),
        ]
        if jwt_tools.looks_like_jwt(auth.secret):
            probes += [
                ("auth.jwt-none-accepted", "JWT with alg 'none' accepted",
                 jwt_tools.unsigned_variant(auth.secret)),
                ("auth.jwt-signature-not-verified", "JWT signature is not verified",
                 jwt_tools.tampered_signature(auth.secret)),
                ("auth.jwt-claims-tamper-accepted", "Modified JWT claims accepted",
                 jwt_tools.tampered_claims(auth.secret)),
            ]
        for rule_id, title, value in probes:
            ex = await ctx.send(ep, auth.with_secret(value), cache=False)
            if meaningful(ex) and similar_bodies(ex, authed):
                ctx.report(FindingDraft(
                    rule_id=rule_id, title=title, category=self.category,
                    severity=Severity.CRITICAL, confidence=Confidence.CONFIRMED,
                    method=ep.method, path=ep.path, url=ex.url, endpoint_id=ep.id,
                    description=f"`{ep.key}` rejects anonymous requests but returned the same "
                                "data when sent a forged/invalid credential. The server is not "
                                "validating credentials correctly.",
                    impact="Attackers can forge credentials and impersonate any user.",
                    remediation="Verify signatures with a pinned algorithm allowlist (never "
                                "accept 'none'), validate exp/nbf/iss/aud, and reject any "
                                "credential that fails validation.",
                    reproduction=["Send the request with the original token: data is returned.",
                                  "Send it with no token: access is denied.",
                                  "Send it with the forged token shown in evidence (redacted "
                                  "here): data is returned."],
                    references=JWT_REFS, cwe="CWE-347" if "jwt" in rule_id else "CWE-287",
                    evidence=[EvidenceDraft.from_exchange(ex, "Request with forged credential")]))
        return True

    def _static_jwt(self, ctx: ScanContext, auth: AuthContext) -> None:
        assert auth.secret is not None
        try:
            info = jwt_tools.inspect_jwt(auth.secret)
        except (ValueError, UnicodeDecodeError):
            return
        relevant = [(s, m) for s, m in info.issues if s != "info"]
        if not relevant:
            return
        worst = max((SEV[s] for s, _ in relevant), key=lambda s: s.rank)
        ctx.report(FindingDraft(
            rule_id="auth.jwt-static-inspection",
            title="Weak JWT configuration (static token inspection)",
            category=self.category, severity=worst, confidence=Confidence.HIGH, path="*",
            dedupe_key=auth.name,
            description="Offline inspection of the token supplied for context "
                        f"'{auth.name}' found: " + "; ".join(m for _, m in relevant)
                        + ". This describes the token as issued; it does not prove how the "
                          "server validates tokens.",
            remediation="Issue short-lived tokens with exp, iss and aud claims, keep secrets out "
                        "of claims, and validate all of them server-side.",
            references=JWT_REFS, cwe="CWE-613",
            evidence=[EvidenceDraft.note("Decoded token (no signature)", "",
                                         **info.summary())]))

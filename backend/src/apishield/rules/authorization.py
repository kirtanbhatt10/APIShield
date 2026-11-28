"""Authorization comparisons across operator-supplied user contexts.

* BOLA (API1:2023): user B reading an object referenced for user A.
* BFLA (API5:2023): a lower-privilege context reaching privileged functions.

Only read-only methods (GET/HEAD) are compared. No identifier ranges are enumerated; only the
identifiers configured by the operator (or documented examples) are used.
"""

from __future__ import annotations

import re

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import ANONYMOUS, EndpointSpec, EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import is_auth_rejection, meaningful, owasp_ref, similar_bodies

ID_PARAM = re.compile(r"(^id$|_id$|Id$|uuid|guid|^key$|number$|^slug$)", re.I)
ADMIN_HINT = re.compile(r"/(admin|administrator|internal|manage|management|superuser|staff|"
                        r"backoffice|ops|debug|config|settings/global)(/|$)", re.I)


def object_params(ep: EndpointSpec) -> list[str]:
    return [p for p in ep.path_params if ID_PARAM.search(p)] or \
        ([ep.path_params[-1]] if ep.path_params else [])


@register
class BolaScanner(BaseScanner):
    id = "bola"
    name = "Broken object level authorization"
    category = Category.BOLA
    min_profile = "standard"
    description = "Requests objects of one user context with another user's credentials."

    async def scan(self, ctx: ScanContext) -> None:
        users = [a for a in ctx.authenticated if a.privilege <= 1] or ctx.authenticated
        # The owner is the context whose object identifiers the operator configured.
        users = sorted(users, key=lambda a: not ctx.options.object_ids.get(a.name))
        if len(users) < 2:
            ctx.log("info", "BOLA checks need two authenticated user contexts; skipped")
            return
        owner, other = users[0], users[1]
        configured = bool(ctx.options.object_ids.get(owner.name))
        eps = [e for e in ctx.safe_endpoints(("GET",)) if object_params(e)][:15]
        for ep in eps:
            url = ctx.url_for(ep, ctx=owner)  # owner's object identifiers
            as_owner = await ctx.send(ep, owner, url=url)
            if not meaningful(as_owner):
                continue
            as_other = await ctx.send(ep, other, url=url)
            if not (meaningful(as_other) and similar_bodies(as_owner, as_other)):
                continue
            as_anon = await ctx.send(ep, ANONYMOUS, url=url)
            protected = is_auth_rejection(as_anon)
            if not protected:
                ctx.log("info", f"{ep.key}: object readable anonymously too; handled by the "
                                "authentication checks")
                continue
            conf = Confidence.HIGH if configured else Confidence.MANUAL
            ctx.report(FindingDraft(
                rule_id="bola.cross-user-object-access",
                title="Object of one user readable by another user",
                category=self.category, severity=Severity.HIGH, confidence=conf,
                method=ep.method, path=ep.path, url=url, endpoint_id=ep.id,
                parameter=",".join(object_params(ep)),
                description=f"`{ep.key}` requires authentication (anonymous request was "
                            f"rejected with {as_anon.status}), yet context '{other.name}' "
                            f"received the same object as '{owner.name}'."
                            + ("" if configured else
                               " The identifier came from the specification example, not from "
                               "an operator-confirmed object of the owner, so verify the object "
                               "really belongs to only one user."),
                impact="Users can read other users' records by changing an identifier.",
                remediation="Authorize every object access against the authenticated principal "
                            "(e.g. filter queries by owner/tenant) rather than trusting the ID in "
                            "the request. Prefer unguessable identifiers as defence in depth.",
                reproduction=[f"As '{owner.name}': GET {url} -> 200 with object",
                              f"As '{other.name}': GET {url} -> 200 with the same object",
                              f"Anonymous: GET {url} -> {as_anon.status}"],
                references=[owasp_ref("0xa1-broken-object-level-authorization/")],
                cwe="CWE-639",
                evidence=[EvidenceDraft.from_exchange(as_owner, f"As owner '{owner.name}'"),
                          EvidenceDraft.from_exchange(as_other, f"As other user '{other.name}'"),
                          EvidenceDraft.from_exchange(as_anon, "Anonymous", excerpt="")]))


@register
class FunctionLevelAuthzScanner(BaseScanner):
    id = "bfla"
    name = "Broken function level authorization"
    category = Category.FUNCTION_AUTHZ
    min_profile = "standard"
    description = "Compares privileged and lower-privilege contexts on administrative functions."

    async def scan(self, ctx: ScanContext) -> None:
        auth = ctx.authenticated
        if not auth:
            return
        high = max(auth, key=lambda a: a.privilege)
        lows = [a for a in auth if a.privilege < high.privilege]
        eps = [e for e in ctx.safe_endpoints(("GET",))
               if ADMIN_HINT.search(e.path) or any("admin" in t.lower() for t in e.tags)][:15]
        if not eps:
            return
        if not lows:
            ctx.log("info", "BFLA needs a lower-privilege context than "
                            f"'{high.name}'; only anonymous access is compared")
        for ep in eps:
            as_high = await ctx.send(ep, high)
            as_anon = await ctx.send(ep, ANONYMOUS)
            if meaningful(as_anon):
                ctx.report(FindingDraft(
                    rule_id="bfla.admin-function-anonymous",
                    title="Administrative function reachable without authentication",
                    category=self.category, severity=Severity.HIGH,
                    confidence=Confidence.HIGH if meaningful(as_high) and
                    similar_bodies(as_high, as_anon) else Confidence.MEDIUM,
                    method=ep.method, path=ep.path, url=as_anon.url, endpoint_id=ep.id,
                    description=f"`{ep.key}` looks administrative and returned data to an "
                                "anonymous request.",
                    impact="Unauthenticated users can access privileged functionality.",
                    remediation="Deny by default and require an administrative role for "
                                "administrative routes.",
                    references=[owasp_ref("0xa5-broken-function-level-authorization/")],
                    cwe="CWE-285",
                    evidence=[EvidenceDraft.from_exchange(as_anon, "Anonymous request")]))
                continue
            if not meaningful(as_high):
                continue
            for low in lows:
                as_low = await ctx.send(ep, low)
                if meaningful(as_low) and similar_bodies(as_high, as_low):
                    ctx.report(FindingDraft(
                        rule_id="bfla.privileged-function-low-privilege",
                        title="Privileged function accessible to lower-privilege user",
                        category=self.category, severity=Severity.HIGH,
                        confidence=Confidence.HIGH, method=ep.method, path=ep.path,
                        url=as_low.url, endpoint_id=ep.id, dedupe_key=low.name,
                        description=f"Context '{low.name}' (role {low.role}) got the same "
                                    f"response from `{ep.key}` as '{high.name}' "
                                    f"(role {high.role}).",
                        impact="Regular users can perform administrative actions or view "
                               "administrative data.",
                        remediation="Enforce role checks server-side on every privileged "
                                    "route; do not rely on hiding UI elements.",
                        reproduction=[f"As '{high.name}': GET {as_high.url} -> {as_high.status}",
                                      f"As '{low.name}': GET {as_low.url} -> {as_low.status} "
                                      "(same body)"],
                        references=[owasp_ref("0xa5-broken-function-level-authorization/")],
                        cwe="CWE-285",
                        evidence=[EvidenceDraft.from_exchange(as_high, f"As '{high.name}'"),
                                  EvidenceDraft.from_exchange(as_low, f"As '{low.name}'")]))

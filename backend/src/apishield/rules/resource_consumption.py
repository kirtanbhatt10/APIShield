"""Unrestricted resource consumption (API4:2023): rate limiting and pagination limits.

Never a denial-of-service test: a short, bounded burst at the target's configured request rate
and a single oversized-page request. Request budgets and throttling always apply.
"""

from __future__ import annotations

import re
from typing import Any

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EndpointSpec, EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref

REF = owasp_ref("0xa4-unrestricted-resource-consumption/")
RL_HEADERS = ("ratelimit", "ratelimit-limit", "ratelimit-policy", "x-ratelimit-limit",
              "x-rate-limit-limit", "x-ratelimit-remaining", "retry-after")
PAGE_PARAM = re.compile(r"^(limit|page_?size|per_?page|count|size|max_?results|top|take)$", re.I)
BURST = 15


def _count_items(data: Any) -> int:
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        lists = [v for v in data.values() if isinstance(v, list)]
        return max((len(v) for v in lists), default=0)
    return 0


@register
class ResourceConsumptionScanner(BaseScanner):
    id = "resource-consumption"
    name = "Rate limiting and resource limits"
    category = Category.RESOURCE_CONSUMPTION
    min_profile = "standard"
    description = f"Bounded {BURST}-request burst to observe throttling; page-size clamping."

    async def scan(self, ctx: ScanContext) -> None:
        auth = ctx.primary_auth
        ep = (ctx.safe_endpoints(("GET",)) or [EndpointSpec("GET", "/")])[0]
        burst = min(BURST, max(0, ctx.client.budget_left - 10))
        statuses: list[int] = []
        limited_headers: dict[str, str] = {}
        last = None
        for _ in range(burst):
            ex = await ctx.send(ep, auth, cache=False)
            last = ex
            if ex.status is None:
                continue
            statuses.append(ex.status)
            for h in RL_HEADERS:
                if ex.header(h) is not None:
                    limited_headers[h] = ex.header(h) or ""
            if ex.status == 429:
                break
        if last is not None and statuses and 429 not in statuses and not limited_headers \
                and all(200 <= s < 400 for s in statuses):
            ctx.report(FindingDraft(
                rule_id="resource.no-rate-limit", title="No rate limiting observed",
                category=self.category, severity=Severity.MEDIUM, confidence=Confidence.LOW,
                method=ep.method, path=ep.path, url=last.url, endpoint_id=ep.id,
                description=f"{len(statuses)} consecutive requests at "
                            f"~{ctx.client.limits.rate_limit_rps:g} req/s all succeeded with no "
                            "429 responses and no rate-limit headers. Limits may still exist at "
                            "higher volumes; this bounded test cannot prove their absence.",
                impact="Without throttling, clients can scrape data, brute-force secrets or "
                       "drive up infrastructure cost.",
                remediation="Apply per-client and per-endpoint rate limits at the gateway and "
                            "advertise them with RateLimit headers / 429 + Retry-After.",
                references=[REF, "https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/"],
                cwe="CWE-770",
                evidence=[EvidenceDraft.from_exchange(last, "Last response of burst", excerpt="",
                                                      statuses=statuses)]))
        elif limited_headers or 429 in statuses:
            ctx.log("info", f"Rate limiting observed: {limited_headers or '429 received'}")

        for ep in ctx.safe_endpoints(("GET",)):
            params = [p for p in ep.params_in("query") if PAGE_PARAM.match(p.get("name", ""))]
            if not params:
                continue
            name = params[0]["name"]
            normal = await ctx.send(ep, auth, params={name: "5"}, cache=False)
            big = await ctx.send(ep, auth, params={name: "100000"}, cache=False)
            n_normal, n_big = _count_items(normal.json()), _count_items(big.json())
            if big.ok and n_big > max(1000, n_normal * 10):
                ctx.report(FindingDraft(
                    rule_id="resource.page-size-unbounded",
                    title="Page size parameter is not capped",
                    category=self.category, severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH, method=ep.method, path=ep.path, url=big.url,
                    parameter=name, endpoint_id=ep.id,
                    description=f"`{name}=100000` returned {n_big} items (vs {n_normal} for "
                                f"`{name}=5`). The server honours arbitrarily large pages.",
                    impact="A single request can force large database reads and responses.",
                    remediation=f"Clamp `{name}` to a sane maximum (e.g. 100) server-side.",
                    references=[REF], cwe="CWE-770",
                    evidence=[EvidenceDraft.from_exchange(big, "Oversized page request",
                                                          excerpt="", items=n_big)]))
            break

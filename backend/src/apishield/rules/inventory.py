"""Improper inventory management: deprecated/older versions and non-production servers."""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import urlsplit

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import meaningful, owasp_ref
from apishield.security.scope import ScopeViolation

VERSION_RE = re.compile(r"/v(\d+)(?=/|$)")
NONPROD_RE = re.compile(r"(^|[.\-])(dev|develop|staging|stage|stg|test|qa|uat|sandbox|beta|"
                        r"preview|internal)([.\-]|\d|$)", re.I)
REF = owasp_ref("0xa9-improper-inventory-management/")


@register
class InventoryScanner(BaseScanner):
    id = "inventory"
    name = "API inventory"
    category = Category.INVENTORY
    min_profile = "passive"
    description = "Deprecated operations, inconsistent versions, non-production servers and " \
                  "older API versions still responding inside the authorised scope."

    async def scan(self, ctx: ScanContext) -> None:
        deprecated = [e for e in ctx.endpoints if e.deprecated]
        if deprecated:
            ctx.report(FindingDraft(
                rule_id="inventory.deprecated-operations",
                title=f"{len(deprecated)} deprecated operation(s) still documented",
                category=self.category, severity=Severity.INFO, confidence=Confidence.CONFIRMED,
                path="*",
                description="Deprecated operations: " + ", ".join(e.key for e in deprecated[:15]),
                impact="Deprecated endpoints often miss newer security controls.",
                remediation="Set a retirement date, monitor usage and remove deprecated "
                            "operations.",
                references=[REF],
                evidence=[EvidenceDraft.note("Specification", "deprecated: true on "
                                             f"{len(deprecated)} operations")]))

        versions = sorted({int(m.group(1)) for e in ctx.endpoints
                           for m in [VERSION_RE.search(e.path)] if m})
        if len(versions) > 1:
            ctx.report(FindingDraft(
                rule_id="inventory.multiple-versions",
                title="Multiple API versions exposed side by side",
                category=self.category, severity=Severity.INFO, confidence=Confidence.CONFIRMED,
                path="*",
                description=f"Imported endpoints span versions {', '.join('v'+str(v) for v in versions)}.",
                remediation="Document a lifecycle for each version and retire old ones.",
                references=[REF],
                evidence=[EvidenceDraft.note("Versions", str(versions))]))

        for server in ctx.spec_servers:
            host = urlsplit(server).hostname or ""
            if NONPROD_RE.search(host):
                ctx.report(FindingDraft(
                    rule_id="inventory.nonprod-server", title="Non-production server documented",
                    category=self.category, severity=Severity.LOW, confidence=Confidence.MEDIUM,
                    path="*", url=server, dedupe_key=host,
                    description=f"The specification lists `{server}`, which looks like a "
                                "development/staging environment.",
                    impact="Non-production environments are often less protected and may hold "
                           "real data.",
                    remediation="Remove internal servers from public documentation and protect "
                                "non-production environments.",
                    references=[REF],
                    evidence=[EvidenceDraft.note("servers", server)]))

        # Older version still answering? (only for GET endpoints and only inside scope)
        if ctx.options.profile == "passive":
            return
        checked = 0
        for ep in ctx.safe_endpoints(("GET",)):
            m = VERSION_RE.search(ep.path)
            if not m or int(m.group(1)) <= 1 or checked >= 3:
                continue
            checked += 1
            current = await ctx.send(ep, ctx.primary_auth)
            if not meaningful(current):
                continue
            older_path = VERSION_RE.sub(f"/v{int(m.group(1)) - 1}", ep.path, count=1)
            if any(e.path == older_path for e in ctx.endpoints):
                continue
            old_ep = replace(ep, path=older_path)
            url = ctx.url_for(old_ep, ctx=ctx.primary_auth)
            try:
                ctx.client.guard.check_static(url)
            except ScopeViolation:
                continue
            old = await ctx.send(old_ep, ctx.primary_auth)
            if meaningful(old):
                ctx.report(FindingDraft(
                    rule_id="inventory.undocumented-old-version",
                    title="Older, undocumented API version still responds",
                    category=self.category, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                    method="GET", path=older_path,
                    url=url,
                    description=f"`GET {older_path}` returned data although only "
                                f"`{ep.path}` is documented.",
                    impact="Old versions frequently lack fixes and controls added later.",
                    remediation="Decommission old versions or bring them under the same "
                                "controls and documentation.",
                    reproduction=[f"curl -s {url}"], references=[REF], cwe="CWE-1059",
                    evidence=[EvidenceDraft.from_exchange(old, "Older version response")]))

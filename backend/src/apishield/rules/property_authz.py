"""Broken object property level authorization (API3:2023).

* Excessive data exposure: sensitive properties returned in responses (read-only, standard).
* Mass assignment: privileged properties accepted on create (comprehensive, intrusive only).
"""

from __future__ import annotations

import json
from typing import Any

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import find_sensitive_fields, owasp_ref, sample_responses

REF = owasp_ref("0xa3-broken-object-property-level-authorization/")
PRIVILEGED_PROPS = {"is_admin": True, "isAdmin": True, "role": "admin", "is_superuser": True,
                    "verified": True}


@register
class ExcessiveDataExposureScanner(BaseScanner):
    id = "property-exposure"
    name = "Sensitive property exposure"
    category = Category.PROPERTY_AUTHZ
    min_profile = "standard"
    description = "Looks for sensitive properties (password hashes, secrets, card data) in " \
                  "API responses."

    async def scan(self, ctx: ScanContext) -> None:
        for ep, ex in await sample_responses(ctx, limit=20):
            if not ex.ok:
                continue
            data = ex.json()
            if data is None:
                continue
            fields = find_sensitive_fields(data)
            if not fields:
                continue
            sev = Severity.HIGH if any(k in f.lower() for f in fields
                                       for k in ("password", "secret", "private", "card", "cvv",
                                                 "ssn")) else Severity.MEDIUM
            ctx.report(FindingDraft(
                rule_id="property.sensitive-fields-exposed",
                title="Sensitive properties returned in API response",
                category=self.category, severity=sev, confidence=Confidence.HIGH,
                method=ep.method, path=ep.path, url=ex.url, endpoint_id=ep.id,
                description=f"`{ep.key}` returns properties that should normally never leave the "
                            f"server: {', '.join(fields[:10])}. Values are redacted in evidence.",
                impact="Clients (and anyone who can call the endpoint) receive secrets or "
                       "regulated data that the UI may simply hide.",
                remediation="Return explicit response DTOs/serializers with an allowlist of "
                            "fields instead of serialising whole objects.",
                references=[REF], cwe="CWE-213",
                evidence=[EvidenceDraft.from_exchange(ex, "Response with sensitive properties",
                                                      fields=fields)]))


def _example_body(schema: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(schema, dict) or schema.get("type") not in (None, "object"):
        return None
    if isinstance(schema.get("example"), dict):
        return dict(schema["example"])
    body: dict[str, Any] = {}
    for name, prop in (schema.get("properties") or {}).items():
        if not isinstance(prop, dict) or prop.get("readOnly"):
            continue
        if "example" in prop:
            body[name] = prop["example"]
        elif prop.get("enum"):
            body[name] = prop["enum"][0]
        else:
            body[name] = {"integer": 1, "number": 1, "boolean": False, "array": [],
                          "object": {}}.get(prop.get("type", "string"), "apishield-test")
    return body


@register
class MassAssignmentScanner(BaseScanner):
    id = "mass-assignment"
    name = "Mass assignment"
    category = Category.PROPERTY_AUTHZ
    min_profile = "comprehensive"
    intrusive = True
    description = "INTRUSIVE: creates test records with extra privileged properties to see if " \
                  "they are accepted. Only runs with explicit confirmation."

    async def scan(self, ctx: ScanContext) -> None:
        eps = [e for e in ctx.endpoints if e.method.upper() == "POST" and e.request_body][:5]
        auth = ctx.primary_auth
        for ep in eps:
            body = _example_body((ep.request_body or {}).get("schema"))
            if body is None:
                if ep.example_body:
                    try:
                        body = json.loads(ep.example_body)
                    except ValueError:
                        continue
                else:
                    continue
            if not isinstance(body, dict):
                continue
            probe = {**body, **{k: v for k, v in PRIVILEGED_PROPS.items() if k not in body}}
            ex = await ctx.send(ep, auth, json_body=probe, cache=False)
            data = ex.json()
            if not ex.ok or not isinstance(data, dict):
                continue
            accepted = [k for k, v in PRIVILEGED_PROPS.items()
                        if k not in body and data.get(k) == v]
            if accepted:
                ctx.report(FindingDraft(
                    rule_id="property.mass-assignment",
                    title="Privileged properties accepted on create (mass assignment)",
                    category=self.category, severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED, method=ep.method, path=ep.path,
                    url=ex.url, endpoint_id=ep.id, parameter=",".join(accepted),
                    description=f"`{ep.key}` accepted and echoed client-supplied "
                                f"{accepted} which are not part of the documented input.",
                    impact="Users can grant themselves elevated privileges or bypass "
                           "verification.",
                    remediation="Bind requests to explicit input schemas; ignore or reject "
                                "unknown properties; never bind role/permission fields from "
                                "client input.",
                    reproduction=["POST the documented example body plus the extra properties "
                                  "shown in evidence.", "Observe the properties in the response."],
                    references=[REF], cwe="CWE-915",
                    evidence=[EvidenceDraft.from_exchange(ex, "Create with extra properties",
                                                          note="A test record was created by "
                                                               "this probe; remove it.")]))

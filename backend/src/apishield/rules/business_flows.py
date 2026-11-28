"""Sensitive business flows (API6:2023): guidance-driven, manual-verification findings.

Business-flow abuse depends on intent, so APIShield does not automate abuse. It identifies
sensitive flows (by operator configuration or naming), checks for anti-automation signals
observed during the scan, and produces structured manual verification guidance.
"""

from __future__ import annotations

import fnmatch
import re

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref

FLOW_HINT = re.compile(r"(checkout|purchase|order|payment|pay|transfer|withdraw|coupon|voucher|"
                       r"redeem|signup|register|invite|reset[-_]?password|forgot|otp|verify|"
                       r"vote|review|comment|booking|reserve|ticket)", re.I)
RL_HEADERS = ("ratelimit-limit", "x-ratelimit-limit", "x-rate-limit-limit", "retry-after")


@register
class BusinessFlowScanner(BaseScanner):
    id = "business-flows"
    name = "Sensitive business flows"
    category = Category.BUSINESS_FLOWS
    min_profile = "standard"
    description = "Flags sensitive flows lacking observable anti-automation controls."

    async def scan(self, ctx: ScanContext) -> None:
        configured = ctx.options.sensitive_flows
        flows = [e for e in ctx.endpoints
                 if e.method.upper() in ("POST", "PUT", "PATCH")
                 and ((configured and any(fnmatch.fnmatch(e.path, g) for g in configured))
                      or (not configured and FLOW_HINT.search(e.path)))][:10]
        if not flows:
            return
        observed_rl = any(ex.header(h) for ex in ctx.observed.values() for h in RL_HEADERS)
        for ep in flows:
            ctx.report(FindingDraft(
                rule_id="business.sensitive-flow-review",
                title="Sensitive business flow needs anti-automation review",
                category=self.category, severity=Severity.LOW if not observed_rl
                else Severity.INFO, confidence=Confidence.MANUAL, method=ep.method,
                path=ep.path, endpoint_id=ep.id,
                description=f"`{ep.key}` looks like a sensitive business flow"
                            + (" (configured by operator)" if configured else "")
                            + ". " + ("No rate-limit signals were observed anywhere during this "
                                      "scan." if not observed_rl else
                                      "Rate-limit headers were observed elsewhere in the API.")
                            + " APIShield does not automate business-flow abuse; verify "
                              "manually.",
                impact="Automated abuse (scalping, coupon/OTP brute force, fake sign-ups, spam) "
                       "can harm the business without any technical bug.",
                remediation="Add per-account and per-device limits, bot detection or "
                            "challenge, step-up verification and monitoring for this flow.",
                reproduction=["In a test environment, script the flow N times with one account.",
                              "Check whether limits, challenges or alerts trigger.",
                              "Repeat from several accounts/IPs to test per-identity limits."],
                references=[owasp_ref("0xa6-unrestricted-access-to-sensitive-business-flows/")],
                cwe="CWE-799",
                evidence=[EvidenceDraft.note("Flow", f"{ep.key} matched sensitive-flow "
                                             "criteria")]))

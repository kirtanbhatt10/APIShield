"""Transport security: HTTPS availability, HTTP->HTTPS redirect, certificate validity."""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.models import EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import owasp_ref
from apishield.security.scope import ScopeViolation

REFS = ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        owasp_ref("0xa8-security-misconfiguration/")]


def _probe_tls(ip: str, host: str, port: int, timeout: float) -> dict[str, object]:
    """Blocking TLS handshake against the *pinned* IP, verifying the real hostname."""
    result: dict[str, object] = {}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            result["valid"] = True
            result["protocol"] = tls.version()
            not_after = cert.get("notAfter")
            if isinstance(not_after, str):
                result["not_after"] = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(not_after), UTC).isoformat()
    except ssl.SSLCertVerificationError as exc:
        result["valid"] = False
        result["error"] = exc.verify_message or str(exc)
        result["code"] = exc.verify_code
    except (OSError, ssl.SSLError) as exc:
        result["valid"] = None
        result["error"] = str(exc)
    for proto, label in ((ssl.TLSVersion.TLSv1, "TLSv1.0"), (ssl.TLSVersion.TLSv1_1, "TLSv1.1")):
        weak = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        weak.check_hostname = False
        weak.verify_mode = ssl.CERT_NONE  # only to test protocol negotiation; no data sent
        try:
            weak.minimum_version = proto
            weak.maximum_version = proto
            weak.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            result.setdefault("weak_untestable", []).append(label)  # type: ignore[union-attr]
            continue
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock, \
                    weak.wrap_socket(sock, server_hostname=host):
                result.setdefault("weak_protocols", []).append(label)  # type: ignore[union-attr]
        except (OSError, ssl.SSLError):
            pass
    return result


@register
class TransportScanner(BaseScanner):
    id = "transport-security"
    name = "TLS and transport security"
    category = Category.TRANSPORT
    min_profile = "passive"
    description = "HTTPS availability, plaintext redirect, certificate validity/expiry, old TLS."

    async def scan(self, ctx: ScanContext) -> None:
        base = urlsplit(ctx.base_url)
        if base.scheme == "http":
            https_url = urlunsplit(("https", base.netloc, base.path or "/", "", ""))
            try:
                ctx.client.guard.check_static(https_url, "GET")
                ex = await ctx.client.request("GET", https_url)
                https_ok = ex.status is not None
            except ScopeViolation:
                https_ok = None
            ctx.report(FindingDraft(
                rule_id="transport.plaintext-http", title="API is served over plaintext HTTP",
                category=self.category,
                severity=Severity.LOW if https_ok else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED, url=ctx.base_url, path="*",
                description="The target base URL uses `http://`. Credentials, tokens and data "
                            "are sent unencrypted."
                            + (" HTTPS also responds; enforce it." if https_ok else ""),
                impact="Network attackers can read and modify traffic, including tokens.",
                remediation="Serve the API only over HTTPS and redirect or refuse HTTP.",
                references=REFS, cwe="CWE-319",
                evidence=[EvidenceDraft.note("Base URL", f"Target base URL is {ctx.base_url}")]))
            return

        # HTTPS target: does the plaintext port redirect?
        http_url = urlunsplit(("http", base.hostname or "", base.path or "/", "", ""))
        try:
            ctx.client.guard.check_static(http_url, "GET")
            ex = await ctx.client.request("GET", http_url)
            if ex.status is not None and not (300 <= ex.status < 400 and
                                              (ex.header("location") or "").startswith("https")):
                ctx.report(FindingDraft(
                    rule_id="transport.http-no-redirect",
                    title="Plaintext HTTP is served without redirecting to HTTPS",
                    category=self.category, severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                    url=http_url, path="*", method="GET",
                    description=f"`{http_url}` answered with HTTP {ex.status} instead of a "
                                "redirect to HTTPS.",
                    remediation="Redirect HTTP to HTTPS (or disable port 80) and enable HSTS.",
                    references=REFS, cwe="CWE-319",
                    evidence=[EvidenceDraft.from_exchange(ex, "Plaintext response", excerpt="")]))
        except ScopeViolation:
            ctx.log("info", "Port 80 is outside scope; skipping HTTP redirect check")

        try:
            approved = await ctx.client.guard.approve(ctx.base_url, "GET")
        except ScopeViolation as exc:
            ctx.log("warning", f"TLS probe skipped: {exc.reason}")
            return
        t = approved.target
        info = await asyncio.to_thread(_probe_tls, approved.ip, t.host, t.port,
                                       ctx.client.limits.timeout)
        ctx.log("info", f"TLS probe: protocol={info.get('protocol')} valid={info.get('valid')}")
        if info.get("valid") is False:
            ctx.report(FindingDraft(
                rule_id="transport.invalid-certificate", title="TLS certificate is not trusted",
                category=self.category, severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
                url=ctx.base_url, path="*",
                description=f"Certificate verification failed: {info.get('error')}.",
                impact="Clients either fail or are configured to skip verification, which "
                       "enables interception.",
                remediation="Install a certificate from a trusted CA that matches the hostname "
                            "and includes the full chain.",
                references=REFS, cwe="CWE-295",
                evidence=[EvidenceDraft.note("TLS handshake", str(info.get("error")), **info)]))
        not_after = info.get("not_after")
        if isinstance(not_after, str):
            days = (datetime.fromisoformat(not_after) - datetime.now(UTC)).days
            if days < 21:
                ctx.report(FindingDraft(
                    rule_id="transport.certificate-expiring",
                    title=f"TLS certificate expires in {days} days",
                    category=self.category,
                    severity=Severity.MEDIUM if days < 7 else Severity.LOW,
                    confidence=Confidence.CONFIRMED, url=ctx.base_url, path="*",
                    description=f"The certificate is valid until {not_after}.",
                    remediation="Renew the certificate and automate renewal.",
                    references=REFS, cwe="CWE-298",
                    evidence=[EvidenceDraft.note("Certificate", f"notAfter={not_after}")]))
        weak = info.get("weak_protocols")
        if weak:
            ctx.report(FindingDraft(
                rule_id="transport.weak-protocol",
                title="Deprecated TLS protocol versions accepted",
                category=self.category, severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                url=ctx.base_url, path="*",
                description=f"The server completed handshakes using {', '.join(weak)}.",  # type: ignore[arg-type]
                remediation="Disable TLS 1.0 and 1.1; support TLS 1.2 and 1.3 only.",
                references=REFS, cwe="CWE-327",
                evidence=[EvidenceDraft.note("Protocol negotiation", f"Accepted: {weak}")]))
        elif info.get("weak_untestable"):
            ctx.log("info", "Local TLS library cannot offer TLS 1.0/1.1; weak protocol support "
                            "could not be tested")

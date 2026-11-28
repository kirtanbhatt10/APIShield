"""Report data assembly and HTML/JSON/PDF rendering from real scan data."""

from __future__ import annotations

import hashlib
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from apishield import __version__
from apishield.engine.registry import BUILTIN_PROFILES
from apishield.models import Finding, Scan, ScanLog, Target, TargetAuthorization
from apishield.models.enums import OWASP_API_2023, Severity
from apishield.security.redaction import REDACTED, redact_text

TEMPLATES = Path(__file__).parent / "templates"
_env = Environment(loader=FileSystemLoader(str(TEMPLATES)),
                   autoescape=select_autoescape(["html", "j2"]), trim_blocks=True,
                   lstrip_blocks=True)
SEV_ORDER = [s.value for s in Severity]

LIMITATIONS = [
    "Automated testing is bounded by the configured request budget, rate limit and duration; "
    "absence of a finding does not prove absence of a vulnerability.",
    "Authorization checks compare only the user contexts supplied by the operator and only "
    "read-only (GET/HEAD) operations unless intrusive tests were explicitly confirmed.",
    "Injection checks use inert error-signature and arithmetic-echo probes; blind or "
    "time-based vulnerabilities are not tested.",
    "Business-flow and SSRF findings marked 'needs manual verification' require human review.",
    "JWT static inspection describes the supplied token, not how the server validates it.",
]


def _strict(ev: dict[str, Any]) -> dict[str, Any]:
    ev = dict(ev)
    ev["request_headers"] = {k: REDACTED for k in ev.get("request_headers", {})}
    ev["response_headers"] = {k: (v if k.lower() in ("content-type", "server",
                                                       "access-control-allow-origin",
                                                       "access-control-allow-credentials",
                                                       "location", "strict-transport-security")
                                  else REDACTED)
                              for k, v in ev.get("response_headers", {}).items()}
    ev["request_body"] = None
    excerpt = ev.get("response_excerpt")
    ev["response_excerpt"] = (excerpt[:200] + " …") if excerpt and len(excerpt) > 200 else excerpt
    return ev


def build_report_data(db: Session, scan: Scan, *, redaction: str = "standard",
                      include_evidence: bool = True) -> dict[str, Any]:
    target = db.get(Target, scan.target_id)
    assert target is not None
    auth = db.get(TargetAuthorization, scan.authorization_id) if scan.authorization_id else None
    findings = list(db.scalars(select(Finding).where(Finding.last_scan_id == scan.id)))
    findings.sort(key=lambda f: (SEV_ORDER.index(f.severity), f.title))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEV_ORDER}
    scope = scan.config.get("scope", {})
    warnings = [log.message for log in db.scalars(
        select(ScanLog).where(ScanLog.scan_id == scan.id, ScanLog.level.in_(["warning", "error"]))
        .order_by(ScanLog.created_at))][:50]
    open_f = [f for f in findings if f.status not in ("false_positive", "accepted_risk")]
    triaged = [f for f in findings if f.status in ("false_positive", "accepted_risk")]

    def f_dict(f: Finding) -> dict[str, Any]:
        evidence = []
        if include_evidence:
            for ev in f.evidence:
                if ev.scan_id != scan.id:
                    continue
                d = {"label": ev.label, "request_method": ev.request_method,
                     "request_url": ev.request_url, "request_headers": ev.request_headers,
                     "request_body": ev.request_body, "response_status": ev.response_status,
                     "response_headers": ev.response_headers,
                     "response_excerpt": ev.response_excerpt, "elapsed_ms": ev.elapsed_ms,
                     "observation": ev.observation}
                evidence.append(_strict(d) if redaction == "strict" else d)
        return {"id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity,
                "confidence": f.confidence, "status": f.status, "category": f.category,
                "owasp": f.owasp, "owasp_name": OWASP_API_2023.get(f.owasp or ""),
                "method": f.method, "path": f.path, "url": f.url, "parameter": f.parameter,
                "description": f.description, "impact": f.impact,
                "reproduction": f.reproduction, "remediation": f.remediation,
                "references": f.references, "cwe": f.cwe, "cvss_vector": f.cvss_vector,
                "cvss_score": f.cvss_score, "first_seen_at": f.first_seen_at.isoformat(),
                "last_seen_at": f.last_seen_at.isoformat(), "evidence": evidence}

    profile = BUILTIN_PROFILES.get(scan.profile_slug)
    worst = next((s for s in SEV_ORDER if counts[s]), None)
    exec_lines = [
        f"APIShield assessed {target.name} ({target.base_url}) using the "
        f"'{scan.profile_slug}' profile on {scan.created_at:%Y-%m-%d}.",
        f"{scan.requests_made} requests were sent to {scan.endpoints_tested} documented "
        f"endpoints; {scan.requests_blocked} requests were blocked by scope enforcement.",
    ]
    if findings:
        exec_lines.append(
            f"{len(findings)} findings were identified: " + ", ".join(
                f"{counts[s]} {s}" for s in SEV_ORDER if counts[s]) + ". "
            + (f"The most severe issues are rated {worst}." if worst else ""))
    else:
        exec_lines.append("No findings were identified within the tested scope and limits.")
    if scan.status != "completed":
        exec_lines.append(f"Note: the scan finished with status '{scan.status}'; results are "
                          "partial.")
    return {
        "generator": f"APIShield {__version__}",
        "generated_at": datetime.now(UTC).isoformat(),
        "redaction": redaction,
        "executive_summary": " ".join(exec_lines),
        "security_score": scan.security_score,
        "scope": {
            "target": target.name, "base_url": scope.get("base_url", target.base_url),
            "allowed_hosts": scope.get("allowed_hosts", []),
            "allowed_ports": scope.get("allowed_ports", []),
            "allowed_paths": scope.get("allowed_paths", []),
            "denied_paths": scope.get("denied_paths", []),
            "allowed_methods": scope.get("allowed_methods", []),
            "authorization": {"authorized_by": auth.authorized_by, "statement": auth.statement,
                              "recorded_at": auth.created_at.isoformat()} if auth else None,
        },
        "configuration": {
            "profile": scan.profile_slug,
            "profile_description": profile.description if profile else "Custom profile",
            "categories": scan.categories, "intrusive_confirmed": scan.intrusive_confirmed,
            "max_requests": scope.get("max_requests"), "rate_limit_rps": scope.get("rate_limit_rps"),
            "max_concurrency": scope.get("max_concurrency"),
            "auth_contexts": len(scan.config.get("auth_profile_ids", [])),
        },
        "scan": {"id": scan.id, "status": scan.status,
                 "created_at": scan.created_at.isoformat(),
                 "started_at": scan.started_at.isoformat() if scan.started_at else None,
                 "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
                 "requests_made": scan.requests_made, "requests_blocked": scan.requests_blocked,
                 "endpoints_tested": scan.endpoints_tested},
        "endpoints": sorted(f"{e.method} {e.path}" for e in target.endpoints),
        "summary": {"total": len(findings), "by_severity": counts,
                    "by_owasp": {k: sum(1 for f in findings if f.owasp == k)
                                 for k in OWASP_API_2023 if any(f.owasp == k for f in findings)}},
        "findings": [f_dict(f) for f in open_f],
        "triaged": [f_dict(f) for f in triaged],
        "warnings": [redact_text(w) for w in warnings],
        "limitations": LIMITATIONS,
    }


def render_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, indent=2, default=str).encode()


def render_html(data: dict[str, Any], title: str) -> bytes:
    return _env.get_template("report.html.j2").render(r=data, title=title,
                                                       owasp=OWASP_API_2023).encode()


def render_pdf(data: dict[str, Any], title: str) -> bytes:
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        PageBreak,
        Paragraph,
        Preformatted,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=title, author="APIShield",
                            leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
                            bottomMargin=18 * mm)
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=10, leading=13.5)
    small = ParagraphStyle("s", parent=body, fontSize=8.5, leading=11)
    code = ParagraphStyle("c", parent=ss["Code"], fontSize=7.5, leading=9.5)
    h1, h2, h3 = ss["Title"], ss["Heading2"], ss["Heading3"]
    sev_color = {"critical": "#b42318", "high": "#d9480f", "medium": "#b08800",
                 "low": "#1971c2", "info": "#5c677d"}

    def p(text: Any, style: ParagraphStyle = body) -> Paragraph:
        return Paragraph(escape(str(text or "")), style)

    story: list[Any] = [p(title, h1), p(f"Generated {data['generated_at'][:19]} UTC by "
                                        f"{data['generator']} · redaction: {data['redaction']}",
                                        small), Spacer(1, 6 * mm),
                        p("Executive summary", h2), p(data["executive_summary"])]
    if data.get("security_score") is not None:
        story.append(p(f"Security score: {data['security_score']}/100 (see methodology in "
                       "docs/SECURITY_RULES.md)"))
    counts = data["summary"]["by_severity"]
    t = Table([["Critical", "High", "Medium", "Low", "Info", "Total"],
               [counts["critical"], counts["high"], counts["medium"], counts["low"],
                counts["info"], data["summary"]["total"]]], hAlign="LEFT")
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                           ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                           ("FONTSIZE", (0, 0), (-1, -1), 9)]))
    story += [Spacer(1, 4 * mm), t, Spacer(1, 4 * mm), p("Assessment scope", h2)]
    sc = data["scope"]
    for label, val in (("Target", f"{sc['target']} — {sc['base_url']}"),
                       ("Allowed hosts", ", ".join(sc["allowed_hosts"])),
                       ("Allowed ports", ", ".join(map(str, sc["allowed_ports"]))),
                       ("Allowed paths", ", ".join(sc["allowed_paths"])),
                       ("Denied paths", ", ".join(sc["denied_paths"]) or "none"),
                       ("Methods", ", ".join(sc["allowed_methods"]))):
        story.append(p(f"{label}: {val}", small))
    if sc.get("authorization"):
        a = sc["authorization"]
        story.append(p(f"Authorization: granted by {a['authorized_by']} "
                       f"(recorded {a['recorded_at'][:10]}) — {a['statement']}", small))
    cfg, sd = data["configuration"], data["scan"]
    story += [p("Scan configuration", h2),
              p(f"Profile {cfg['profile']}: {cfg['profile_description']}", small),
              p(f"Budget {cfg['max_requests']} requests at {cfg['rate_limit_rps']} req/s, "
                f"concurrency {cfg['max_concurrency']}, {cfg['auth_contexts']} auth contexts, "
                f"intrusive tests {'confirmed' if cfg['intrusive_confirmed'] else 'not run'}.",
                small),
              p(f"Started {sd['started_at'] or '-'} · finished {sd['finished_at'] or '-'} · "
                f"{sd['requests_made']} requests · {sd['requests_blocked']} blocked · "
                f"status {sd['status']}", small)]
    for section, items in (("Findings", data["findings"]),
                           ("False positives and accepted risks", data["triaged"])):
        if not items and section != "Findings":
            continue
        story += [PageBreak(), p(section, h2)]
        if not items:
            story.append(p("No findings."))
        for f in items:
            color = sev_color.get(f["severity"], "#333333")
            story.append(Paragraph(f'<font color="{color}"><b>[{f["severity"].upper()}]</b>'
                                   f'</font> {escape(f["title"])}', h3))
            story.append(p(f"{f['method'] or ''} {f['path']} · confidence {f['confidence']} · "
                           f"status {f['status']} · {f['owasp'] or ''} {f['owasp_name'] or ''} · "
                           f"{f['cwe'] or ''}"
                           + (f" · CVSS {f['cvss_score']} ({f['cvss_vector']})"
                              if f["cvss_score"] is not None else ""), small))
            story.append(p(f["description"]))
            if f["impact"]:
                story.append(p("Impact: " + f["impact"]))
            if f["reproduction"]:
                story.append(p("Reproduction:", small))
                for i, step in enumerate(f["reproduction"], 1):
                    story.append(p(f"{i}. {step}", small))
            story.append(p("Remediation: " + f["remediation"]))
            for ev in f["evidence"][:3]:
                lines = [f"# {ev['label']}"]
                if ev.get("request_method"):
                    lines.append(f"{ev['request_method']} {ev['request_url']}")
                    lines += [f"{k}: {v}" for k, v in ev["request_headers"].items()]
                if ev.get("response_status") is not None:
                    lines.append(f"-> HTTP {ev['response_status']}")
                    lines += [f"{k}: {v}" for k, v in list(ev["response_headers"].items())[:12]]
                if ev.get("response_excerpt"):
                    lines.append(ev["response_excerpt"][:800])
                if ev.get("observation"):
                    lines.append(ev["observation"])
                story.append(Preformatted("\n".join(lines)[:2500], code, maxLineLength=110))
            if f["references"]:
                story.append(p("References: " + " · ".join(f["references"]), small))
            story.append(Spacer(1, 4 * mm))
    story += [PageBreak(), p("Limitations", h2)]
    story += [p("• " + line, small) for line in data["limitations"]]
    if data["warnings"]:
        story += [p("Scan warnings", h3)] + [p("• " + w, small) for w in data["warnings"]]
    doc.build(story)
    return buf.getvalue()


def render(data: dict[str, Any], fmt: str, title: str) -> tuple[bytes, str]:
    if fmt == "json":
        content, mime = render_json(data), "application/json"
    elif fmt == "html":
        content, mime = render_html(data, title), "text/html; charset=utf-8"
    elif fmt == "pdf":
        content, mime = render_pdf(data, title), "application/pdf"
    else:
        raise ValueError(f"Unsupported format {fmt}")
    return content, mime


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()

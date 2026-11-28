"""Report generation/download and the AI assistant endpoints."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from apishield.ai import assistant
from apishield.api.deps import Principal, analyst, audit, viewer
from apishield.api.routes.findings import get_finding
from apishield.api.routes.scans import get_scan
from apishield.core.database import get_db
from apishield.models import Finding, Report, Target, UserSettings
from apishield.models.enums import ScanStatus
from apishield.reports.builder import build_report_data, render, sha256
from apishield.schemas import ExplainIn, ExplanationOut, ReportIn, ReportOut

router = APIRouter(tags=["reports"])
MIME = {"html": "text/html; charset=utf-8", "json": "application/json", "pdf": "application/pdf"}


@router.post("/reports", response_model=ReportOut, status_code=201)
def create_report(body: ReportIn, request: Request, p: Principal = Depends(analyst),
                  db: Session = Depends(get_db)) -> Report:
    scan = get_scan(db, p, body.scan_id)
    if not ScanStatus(scan.status).is_terminal:
        raise HTTPException(409, "Reports can be generated once the scan has finished")
    target = db.get(Target, scan.target_id)
    title = body.title or f"{target.name if target else 'API'} security assessment"
    data = build_report_data(db, scan, redaction=body.redaction,
                             include_evidence=body.include_evidence)
    content, _ = render(data, body.format, title)
    rep = Report(workspace_id=p.workspace_id, scan_id=scan.id, created_by_id=p.user.id,
                 title=title, format=body.format, redaction=body.redaction,
                 include_evidence=body.include_evidence, content=content,
                 size_bytes=len(content), sha256=sha256(content))
    db.add(rep)
    db.flush()
    audit(db, request, p, "report.create", "report", rep.id, scan=scan.id, format=body.format)
    db.commit()
    return rep


@router.get("/reports", response_model=list[ReportOut])
def list_reports(scan_id: str | None = None, p: Principal = Depends(viewer),
                 db: Session = Depends(get_db)) -> list[Report]:
    stmt = select(Report).where(Report.workspace_id == p.workspace_id)
    if scan_id:
        stmt = stmt.where(Report.scan_id == scan_id)
    return list(db.scalars(stmt.order_by(Report.created_at.desc()).limit(200)))


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, request: Request, p: Principal = Depends(viewer),
                    db: Session = Depends(get_db)) -> Response:
    rep = db.get(Report, report_id)
    if rep is None or rep.workspace_id != p.workspace_id:
        raise HTTPException(404, "Report not found")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", rep.title).strip("-")[:80] or "report"
    audit(db, request, p, "report.download", "report", rep.id)
    db.commit()
    return Response(rep.content, media_type=MIME[rep.format], headers={
        "Content-Disposition": f'attachment; filename="{safe}.{rep.format}"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                   "sandbox"})


@router.delete("/reports/{report_id}", status_code=204)
def delete_report(report_id: str, request: Request, p: Principal = Depends(analyst),
                  db: Session = Depends(get_db)) -> None:
    rep = db.get(Report, report_id)
    if rep is None or rep.workspace_id != p.workspace_id:
        raise HTTPException(404, "Report not found")
    audit(db, request, p, "report.delete", "report", rep.id)
    db.delete(rep)
    db.commit()


# ---------- AI assistant ----------
@router.get("/ai/status")
def ai_status(_: Principal = Depends(viewer)) -> dict[str, object]:
    return assistant.provider_status()


@router.post("/findings/{finding_id}/explain", response_model=ExplanationOut)
def explain_finding(finding_id: str, body: ExplainIn, request: Request,
                    p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> ExplanationOut:
    f = get_finding(db, p, finding_id)
    stored = db.scalar(select(UserSettings).where(UserSettings.user_id == p.user.id))
    consent = body.consent and bool(stored and stored.ai_consent)
    if body.use_ai and body.consent and not consent:
        raise HTTPException(403, "Enable AI data sharing consent in Settings first")
    result = assistant.explain(f, use_ai=body.use_ai, consent=consent,
                               include_evidence=body.include_evidence)
    if result.ai_generated:
        audit(db, request, p, "ai.explain", "finding", f.id, provider=result.provider,
              evidence=body.include_evidence)
        db.commit()
    return ExplanationOut(**result.as_dict())


@router.get("/scans/{scan_id}/summary")
def scan_summary(scan_id: str, p: Principal = Depends(viewer),
                 db: Session = Depends(get_db)) -> dict[str, str]:
    scan = get_scan(db, p, scan_id)
    findings = list(db.scalars(select(Finding).where(Finding.last_scan_id == scan.id)))
    return {"source": "deterministic", "summary": assistant.summarize_scan(findings)}

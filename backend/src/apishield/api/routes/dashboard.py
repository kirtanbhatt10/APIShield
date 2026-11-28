"""Dashboard aggregates. Every number is computed from stored data."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from apishield.api.deps import Principal, viewer
from apishield.core.database import get_db
from apishield.engine.models import security_score
from apishield.models import Finding, Scan, Target
from apishield.models.enums import Confidence, FindingStatus, ScanStatus, Severity

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
OPEN = [s.value for s in FindingStatus if s.is_open]


@router.get("/summary")
def summary(days: int = Query(30, ge=7, le=365), p: Principal = Depends(viewer),
            db: Session = Depends(get_db)) -> dict[str, Any]:
    ws = p.workspace_id
    targets = db.scalar(select(func.count()).select_from(Target)
                        .where(Target.workspace_id == ws)) or 0
    scan_counts = dict(db.execute(select(Scan.status, func.count()).where(
        Scan.workspace_id == ws).group_by(Scan.status)).all())
    open_by_sev = dict(db.execute(select(Finding.severity, func.count()).where(
        Finding.workspace_id == ws, Finding.status.in_(OPEN)).group_by(Finding.severity)).all())
    by_status = dict(db.execute(select(Finding.status, func.count()).where(
        Finding.workspace_id == ws).group_by(Finding.status)).all())
    by_category = dict(db.execute(select(Finding.category, func.count()).where(
        Finding.workspace_id == ws, Finding.status.in_(OPEN)).group_by(Finding.category)).all())

    open_rows = db.execute(select(Finding.severity, Finding.confidence).where(
        Finding.workspace_id == ws, Finding.status.in_(OPEN))).all()
    score = security_score([(Severity(s), Confidence(c)) for s, c in open_rows]) \
        if targets else None

    since = datetime.now(UTC) - timedelta(days=days)
    trend_rows = db.execute(select(Finding.first_seen_at, Finding.severity).where(
        Finding.workspace_id == ws, Finding.first_seen_at >= since)).all()
    resolved_rows = db.execute(select(Finding.resolved_at).where(
        Finding.workspace_id == ws, Finding.resolved_at.is_not(None),
        Finding.resolved_at >= since)).all()
    trend: dict[str, dict[str, int]] = {}
    for i in range(days + 1):
        d = (since + timedelta(days=i)).date().isoformat()
        trend[d] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "resolved": 0}
    for seen, sev in trend_rows:
        key = seen.date().isoformat()
        if key in trend:
            trend[key][sev] += 1
    for (resolved,) in resolved_rows:
        if resolved is None:
            continue
        key = resolved.date().isoformat()
        if key in trend:
            trend[key]["resolved"] += 1

    top_endpoints = [
        {"target_id": t, "method": m, "path": path, "count": n, "target_name": name}
        for t, m, path, n, name in db.execute(
            select(Finding.target_id, Finding.method, Finding.path, func.count(), Target.name)
            .join(Target, Target.id == Finding.target_id)
            .where(Finding.workspace_id == ws, Finding.status.in_(OPEN), Finding.path != "*",
                   Finding.path != "")
            .group_by(Finding.target_id, Finding.method, Finding.path, Target.name)
            .order_by(func.count().desc()).limit(5)).all()]

    recent_scans = [
        {"id": s.id, "target_id": s.target_id, "target_name": name, "status": s.status,
         "profile": s.profile_slug, "created_at": s.created_at, "finished_at": s.finished_at,
         "findings_count": s.findings_count, "security_score": s.security_score}
        for s, name in db.execute(select(Scan, Target.name).join(Target)
                                  .where(Scan.workspace_id == ws)
                                  .order_by(Scan.created_at.desc()).limit(8)).all()]
    recent_findings = [
        {"id": f.id, "title": f.title, "severity": f.severity, "confidence": f.confidence,
         "status": f.status, "method": f.method, "path": f.path, "target_name": name,
         "first_seen_at": f.first_seen_at}
        for f, name in db.execute(select(Finding, Target.name).join(Target)
                                  .where(Finding.workspace_id == ws)
                                  .order_by(Finding.first_seen_at.desc()).limit(8)).all()]

    return {
        "targets": targets,
        "scans": {
            "total": sum(scan_counts.values()),
            "completed": scan_counts.get(ScanStatus.COMPLETED.value, 0),
            "active": sum(scan_counts.get(s, 0) for s in ("pending", "queued", "running")),
            "failed": scan_counts.get(ScanStatus.FAILED.value, 0),
            "cancelled": scan_counts.get(ScanStatus.CANCELLED.value, 0),
        },
        "open_findings": {s.value: open_by_sev.get(s.value, 0) for s in Severity},
        "findings_by_status": {s.value: by_status.get(s.value, 0) for s in FindingStatus},
        "resolved": by_status.get(FindingStatus.RESOLVED.value, 0),
        "open_by_category": by_category,
        "security_score": score,
        "trend": [{"date": d, **v} for d, v in trend.items()],
        "top_endpoints": top_endpoints,
        "recent_scans": recent_scans,
        "recent_findings": recent_findings,
    }

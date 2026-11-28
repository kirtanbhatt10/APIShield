"""Vulnerability management: search/filter, details, lifecycle, notes, assignment, CVSS."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from apishield.api.deps import Page, Principal, analyst, audit, pagination, viewer
from apishield.core.database import get_db
from apishield.models import Finding, FindingHistory, Target, User
from apishield.models.enums import Confidence, FindingStatus, Severity
from apishield.schemas import (
    FindingAssignIn,
    FindingCvssIn,
    FindingDetailOut,
    FindingNoteIn,
    FindingOut,
    FindingStatusIn,
    HistoryOut,
    PageOut,
)
from apishield.services.cvss import CvssError, base_score
from apishield.services.findings import TransitionError, transition

router = APIRouter(prefix="/findings", tags=["findings"])

SEV_ORDER = case({s.value: s.rank for s in Severity}, value=Finding.severity, else_=-1)
CONF_ORDER = case({c.value: c.rank for c in Confidence}, value=Finding.confidence, else_=-1)
SORTS = {
    "severity": (SEV_ORDER.desc(), CONF_ORDER.desc()),
    "confidence": (CONF_ORDER.desc(), SEV_ORDER.desc()),
    "last_seen": (Finding.last_seen_at.desc(),),
    "first_seen": (Finding.first_seen_at.desc(),),
    "title": (Finding.title.asc(),),
}


def get_finding(db: Session, p: Principal, finding_id: str) -> Finding:
    f = db.get(Finding, finding_id)
    if f is None or f.workspace_id != p.workspace_id:
        raise HTTPException(404, "Finding not found")
    return f


def detail(db: Session, f: Finding) -> FindingDetailOut:
    out = FindingDetailOut.model_validate(f)
    t = db.get(Target, f.target_id)
    out.target_name = t.name if t else None
    actors = {h.actor_id for h in f.history if h.actor_id}
    emails = dict(db.execute(select(User.id, User.email).where(User.id.in_(actors))).all()) \
        if actors else {}
    out.history = [HistoryOut.model_validate(h).model_copy(
        update={"actor_email": emails.get(h.actor_id) if h.actor_id else None})
        for h in f.history]
    return out


@router.get("", response_model=PageOut[FindingOut])
def list_findings(page: Page = Depends(pagination),
                  q: str | None = Query(None, max_length=200),
                  severity: list[Severity] | None = Query(None),
                  status: list[FindingStatus] | None = Query(None),
                  category: list[str] | None = Query(None),
                  target_id: str | None = None, scan_id: str | None = None,
                  confidence: list[Confidence] | None = Query(None),
                  open_only: bool = False,
                  sort: str = Query("severity", pattern="^(severity|confidence|last_seen|"
                                                         "first_seen|title)$"),
                  p: Principal = Depends(viewer),
                  db: Session = Depends(get_db)) -> PageOut[FindingOut]:
    stmt = select(Finding).where(Finding.workspace_id == p.workspace_id)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Finding.title.ilike(like), Finding.path.ilike(like),
                              Finding.rule_id.ilike(like)))
    if severity:
        stmt = stmt.where(Finding.severity.in_([s.value for s in severity]))
    if status:
        stmt = stmt.where(Finding.status.in_([s.value for s in status]))
    if open_only:
        stmt = stmt.where(Finding.status.in_([s.value for s in FindingStatus if s.is_open]))
    if confidence:
        stmt = stmt.where(Finding.confidence.in_([c.value for c in confidence]))
    if category:
        stmt = stmt.where(Finding.category.in_(category))
    if target_id:
        stmt = stmt.where(Finding.target_id == target_id)
    if scan_id:
        stmt = stmt.where(Finding.last_scan_id == scan_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(db.scalars(stmt.order_by(*SORTS[sort], Finding.id).offset(page.offset)
                           .limit(page.page_size)))
    names = dict(db.execute(select(Target.id, Target.name).where(
        Target.id.in_({f.target_id for f in rows}))).all()) if rows else {}
    items = [FindingOut.model_validate(f).model_copy(update={"target_name": names.get(f.target_id)})
             for f in rows]
    return PageOut(items=items, total=total, page=page.page, page_size=page.page_size)


@router.get("/{finding_id}", response_model=FindingDetailOut)
def read_finding(finding_id: str, p: Principal = Depends(viewer),
                 db: Session = Depends(get_db)) -> FindingDetailOut:
    return detail(db, get_finding(db, p, finding_id))


@router.post("/{finding_id}/status", response_model=FindingDetailOut)
def set_status(finding_id: str, body: FindingStatusIn, request: Request,
               p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> FindingDetailOut:
    f = get_finding(db, p, finding_id)
    old = f.status
    try:
        transition(f, body.status, p.user.id, body.note)
    except TransitionError as exc:
        raise HTTPException(409, str(exc)) from exc
    audit(db, request, p, "finding.status", "finding", f.id, from_status=old,
          to_status=body.status.value)
    db.commit()
    return detail(db, f)


@router.post("/{finding_id}/notes", response_model=FindingDetailOut)
def add_note(finding_id: str, body: FindingNoteIn, request: Request,
             p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> FindingDetailOut:
    f = get_finding(db, p, finding_id)
    f.history.append(FindingHistory(action="note", actor_id=p.user.id, note=body.note))
    audit(db, request, p, "finding.note", "finding", f.id)
    db.commit()
    return detail(db, f)


@router.post("/{finding_id}/assign", response_model=FindingDetailOut)
def assign(finding_id: str, body: FindingAssignIn, request: Request,
           p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> FindingDetailOut:
    f = get_finding(db, p, finding_id)
    if body.assignee_id:
        u = db.get(User, body.assignee_id)
        if u is None or u.workspace_id != p.workspace_id:
            raise HTTPException(404, "User not found")
    f.assignee_id = body.assignee_id
    f.history.append(FindingHistory(action="assign", actor_id=p.user.id,
                                    note=f"Assigned to {body.assignee_id or 'nobody'}"))
    audit(db, request, p, "finding.assign", "finding", f.id, assignee=body.assignee_id)
    db.commit()
    return detail(db, f)


@router.post("/{finding_id}/cvss", response_model=FindingDetailOut)
def set_cvss(finding_id: str, body: FindingCvssIn, request: Request,
             p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> FindingDetailOut:
    """Record an analyst-assessed CVSS v3.1 vector; the score is computed, never guessed."""
    f = get_finding(db, p, finding_id)
    if body.vector:
        try:
            f.cvss_score = base_score(body.vector)
        except CvssError as exc:
            raise HTTPException(400, str(exc)) from exc
        f.cvss_vector = body.vector
    else:
        f.cvss_vector, f.cvss_score = None, None
    f.history.append(FindingHistory(action="cvss", actor_id=p.user.id,
                                    note=f"CVSS set to {f.cvss_vector or 'none'} "
                                         f"({f.cvss_score if f.cvss_score is not None else '-'})"))
    audit(db, request, p, "finding.cvss", "finding", f.id, vector=body.vector)
    db.commit()
    return detail(db, f)

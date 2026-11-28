"""Scans, scan logs, scan profiles and the scanner catalogue."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from apishield.api.deps import Page, Principal, analyst, audit, pagination, viewer
from apishield.api.routes.targets import get_target
from apishield.core.database import get_db
from apishield.engine.registry import BUILTIN_PROFILES, all_scanners
from apishield.models import Finding, Scan, ScanLog, ScanProfile, Target
from apishield.models.enums import CATEGORY_OWASP, ScanStatus
from apishield.schemas import (
    PageOut,
    ScanIn,
    ScanLogOut,
    ScannerOut,
    ScanOut,
    ScanProfileIn,
    ScanProfileOut,
)
from apishield.services.scans import ScanRequestError, create_scan
from apishield.workers import get_worker

router = APIRouter(tags=["scans"])


def get_scan(db: Session, p: Principal, scan_id: str) -> Scan:
    s = db.get(Scan, scan_id)
    if s is None or s.workspace_id != p.workspace_id:
        raise HTTPException(404, "Scan not found")
    return s


def scan_out(db: Session, s: Scan) -> ScanOut:
    out = ScanOut.model_validate(s)
    t = db.get(Target, s.target_id)
    out.target_name = t.name if t else None
    out.severity_counts = dict(db.execute(
        select(Finding.severity, func.count()).where(Finding.last_scan_id == s.id)
        .group_by(Finding.severity)).all())
    return out


@router.post("/scans", response_model=ScanOut, status_code=202)
def start_scan(body: ScanIn, request: Request, p: Principal = Depends(analyst),
               db: Session = Depends(get_db)) -> ScanOut:
    target = get_target(db, p, body.target_id)
    options = {"ssrf_callback_url": str(body.ssrf_callback_url) if body.ssrf_callback_url
               else None, "object_ids": body.object_ids, "sensitive_flows": body.sensitive_flows}
    source = "sdk" if request.headers.get("x-apishield-client") == "sdk" else (
        "api" if p.via == "api_key" else "dashboard")
    try:
        scan = create_scan(db, workspace_id=p.workspace_id, user_id=p.user.id, target=target,
                           profile_slug=body.profile, categories=body.categories,
                           auth_profile_ids=body.auth_profile_ids,
                           intrusive_confirmed=body.intrusive_confirmed, options=options,
                           source=source)
    except ScanRequestError as exc:
        raise HTTPException(exc.code, str(exc)) from exc
    audit(db, request, p, "scan.start", "scan", scan.id, target=target.id, profile=body.profile,
          intrusive=body.intrusive_confirmed)
    db.commit()
    get_worker().submit(scan.id)  # returns immediately; never blocks the request handler
    db.refresh(scan)
    return scan_out(db, scan)


@router.get("/scans", response_model=PageOut[ScanOut])
def list_scans(page: Page = Depends(pagination), target_id: str | None = None,
               status: ScanStatus | None = None, p: Principal = Depends(viewer),
               db: Session = Depends(get_db)) -> PageOut[ScanOut]:
    stmt = select(Scan).where(Scan.workspace_id == p.workspace_id)
    if target_id:
        stmt = stmt.where(Scan.target_id == target_id)
    if status:
        stmt = stmt.where(Scan.status == status.value)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(Scan.created_at.desc()).offset(page.offset)
                      .limit(page.page_size))
    return PageOut(items=[scan_out(db, s) for s in rows], total=total, page=page.page,
                   page_size=page.page_size)


@router.get("/scans/{scan_id}", response_model=ScanOut)
def read_scan(scan_id: str, p: Principal = Depends(viewer),
              db: Session = Depends(get_db)) -> ScanOut:
    return scan_out(db, get_scan(db, p, scan_id))


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(scan_id: str, request: Request, p: Principal = Depends(analyst),
                db: Session = Depends(get_db)) -> ScanOut:
    s = get_scan(db, p, scan_id)
    if ScanStatus(s.status).is_terminal:
        raise HTTPException(409, f"Scan already {s.status}")
    s.cancel_requested = True
    if s.status in (ScanStatus.PENDING.value, ScanStatus.QUEUED.value):
        from datetime import UTC, datetime

        s.status = ScanStatus.CANCELLED.value
        s.finished_at = datetime.now(UTC)
    db.add(ScanLog(scan_id=s.id, level="warning", message=f"Cancellation requested by "
                                                          f"{p.user.email}"))
    audit(db, request, p, "scan.cancel", "scan", s.id)
    db.commit()
    get_worker().cancel(s.id)
    return scan_out(db, s)


@router.get("/scans/{scan_id}/logs", response_model=list[ScanLogOut])
def scan_logs(scan_id: str, after: str | None = None, limit: int = Query(500, ge=1, le=2000),
              p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[ScanLog]:
    s = get_scan(db, p, scan_id)
    stmt = select(ScanLog).where(ScanLog.scan_id == s.id)
    if after:
        ref = db.get(ScanLog, after)
        if ref is not None:
            stmt = stmt.where(ScanLog.created_at > ref.created_at)
    return list(db.scalars(stmt.order_by(ScanLog.created_at).limit(limit)))


# ---------- profiles & scanners ----------
@router.get("/scanners", response_model=list[ScannerOut])
def list_scanners(_: Principal = Depends(viewer)) -> list[ScannerOut]:
    return [ScannerOut(id=c.id, name=c.name, category=c.category.value,
                       owasp=CATEGORY_OWASP.get(c.category), min_profile=c.min_profile,
                       intrusive=c.intrusive, description=c.description)
            for c in sorted(all_scanners().values(), key=lambda c: c.id)]


@router.get("/scan-profiles", response_model=list[ScanProfileOut])
def list_profiles(p: Principal = Depends(viewer),
                  db: Session = Depends(get_db)) -> list[ScanProfileOut]:
    out = [ScanProfileOut(slug=b.slug, name=b.name, description=b.description, level=b.level,
                          categories=[], intrusive=b.intrusive, builtin=True)
           for b in BUILTIN_PROFILES.values()]
    for c in db.scalars(select(ScanProfile).where(ScanProfile.workspace_id == p.workspace_id)):
        out.append(ScanProfileOut(slug=c.slug, name=c.name, description=c.description,
                                  level=c.base_level, categories=list(c.categories),
                                  intrusive=c.intrusive, builtin=False))
    return out


@router.post("/scan-profiles", response_model=ScanProfileOut, status_code=201)
def create_profile(body: ScanProfileIn, request: Request, p: Principal = Depends(analyst),
                   db: Session = Depends(get_db)) -> ScanProfileOut:
    if body.slug in BUILTIN_PROFILES or db.scalar(select(ScanProfile.id).where(
            ScanProfile.workspace_id == p.workspace_id, ScanProfile.slug == body.slug)):
        raise HTTPException(409, "Profile slug already in use")
    scanners = all_scanners()
    valid = set(scanners) | {c.category.value for c in scanners.values()}
    bad = [c for c in body.categories if c not in valid]
    if bad:
        raise HTTPException(400, f"Unknown scanners/categories: {bad}")
    intrusive = any(c.intrusive for c in scanners.values()
                    if c.id in body.categories or c.category.value in body.categories)
    prof = ScanProfile(workspace_id=p.workspace_id, slug=body.slug, name=body.name,
                       description=body.description, base_level=body.base_level,
                       categories=body.categories, intrusive=intrusive)
    db.add(prof)
    audit(db, request, p, "scan_profile.create", "scan_profile", None, slug=body.slug)
    db.commit()
    return ScanProfileOut(slug=prof.slug, name=prof.name, description=prof.description,
                          level=prof.base_level, categories=prof.categories,
                          intrusive=prof.intrusive, builtin=False)


@router.delete("/scan-profiles/{slug}", status_code=204)
def delete_profile(slug: str, request: Request, p: Principal = Depends(analyst),
                   db: Session = Depends(get_db)) -> None:
    prof = db.scalar(select(ScanProfile).where(ScanProfile.workspace_id == p.workspace_id,
                                               ScanProfile.slug == slug))
    if prof is None:
        raise HTTPException(404, "Profile not found")
    audit(db, request, p, "scan_profile.delete", "scan_profile", prof.id, slug=slug)
    db.delete(prof)
    db.commit()

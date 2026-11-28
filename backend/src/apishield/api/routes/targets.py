"""Targets, scope, authorization, authentication profiles, endpoints and spec import."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from apishield.api.deps import Page, Principal, analyst, audit, pagination, viewer
from apishield.core.config import get_settings
from apishield.core.database import get_db
from apishield.importers.openapi import ImportErrorInvalid, parse_openapi
from apishield.importers.postman import detect_and_parse, parse_postman
from apishield.models import (
    AuthenticationProfile,
    Endpoint,
    Finding,
    FindingEvidence,
    Scan,
    Target,
    TargetAuthorization,
)
from apishield.schemas import (
    AuthorizationIn,
    AuthorizationOut,
    AuthProfileIn,
    AuthProfileOut,
    AuthProfileUpdateIn,
    EndpointIn,
    EndpointOut,
    ImportIn,
    ImportOut,
    PageOut,
    ScanOut,
    TargetIn,
    TargetOut,
    TargetUpdateIn,
)
from apishield.services import targets as svc

router = APIRouter(prefix="/targets", tags=["targets"])
SCOPE_FIELDS = ("allowed_hosts", "allowed_ports", "allowed_paths", "denied_paths",
                "allowed_methods", "max_requests", "max_concurrency", "request_timeout",
                "max_duration_seconds", "rate_limit_rps", "lab_mode")


def get_target(db: Session, p: Principal, target_id: str) -> Target:
    t = db.get(Target, target_id)
    if t is None or t.workspace_id != p.workspace_id:  # tenant isolation
        raise HTTPException(404, "Target not found")
    return t


def to_out(db: Session, t: Target) -> TargetOut:
    out = TargetOut.model_validate(t)
    for k, v in svc.target_stats(db, t).items():
        setattr(out, k, v)
    return out


def _check_lab_mode(lab_mode: bool | None) -> None:
    if lab_mode and not get_settings().allow_private_targets:
        raise HTTPException(400, "Lab mode is disabled on this instance. Set "
                                 "APISHIELD_ALLOW_PRIVATE_TARGETS=true only for isolated labs.")


@router.get("", response_model=PageOut[TargetOut])
def list_targets(page: Page = Depends(pagination), q: str | None = Query(None, max_length=100),
                 enabled: bool | None = None, p: Principal = Depends(viewer),
                 db: Session = Depends(get_db)) -> PageOut[TargetOut]:
    stmt = select(Target).where(Target.workspace_id == p.workspace_id)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Target.name.ilike(like), Target.base_url.ilike(like)))
    if enabled is not None:
        stmt = stmt.where(Target.enabled == enabled)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(Target.created_at.desc()).offset(page.offset)
                      .limit(page.page_size))
    return PageOut(items=[to_out(db, t) for t in rows], total=total, page=page.page,
                   page_size=page.page_size)


@router.post("", response_model=TargetOut, status_code=201)
def create_target(body: TargetIn, request: Request, p: Principal = Depends(analyst),
                  db: Session = Depends(get_db)) -> TargetOut:
    _check_lab_mode(body.lab_mode)
    if db.scalar(select(Target.id).where(Target.workspace_id == p.workspace_id,
                                         Target.name == body.name)):
        raise HTTPException(409, "A target with this name already exists")
    base = str(body.base_url).rstrip("/")
    t = Target(workspace_id=p.workspace_id, created_by_id=p.user.id, name=body.name,
               description=body.description, base_url=base, target_type=body.target_type.value,
               environment=body.environment, default_headers=body.default_headers)
    for f in SCOPE_FIELDS:
        v = getattr(body, f)
        if v is not None:
            setattr(t, f, v)
    if not t.allowed_hosts:
        t.allowed_hosts = svc.default_hosts(base)
    if not t.allowed_ports:
        t.allowed_ports = svc.default_ports(base)
    try:
        svc.validate_scope(t)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    db.add(t)
    db.flush()
    audit(db, request, p, "target.create", "target", t.id, base_url=base)
    db.commit()
    db.refresh(t)
    return to_out(db, t)


@router.get("/{target_id}", response_model=TargetOut)
def read_target(target_id: str, p: Principal = Depends(viewer),
                db: Session = Depends(get_db)) -> TargetOut:
    return to_out(db, get_target(db, p, target_id))


@router.patch("/{target_id}", response_model=TargetOut)
def update_target(target_id: str, body: TargetUpdateIn, request: Request,
                  p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> TargetOut:
    t = get_target(db, p, target_id)
    _check_lab_mode(body.lab_mode)
    data = body.model_dump(exclude_unset=True)
    if "base_url" in data and data["base_url"] is not None:
        data["base_url"] = str(data["base_url"]).rstrip("/")
    if "name" in data and data["name"] != t.name and db.scalar(
            select(Target.id).where(Target.workspace_id == p.workspace_id,
                                    Target.name == data["name"])):
        raise HTTPException(409, "A target with this name already exists")
    for k, v in data.items():
        if v is not None:
            setattr(t, k, v)
    try:
        svc.validate_scope(t)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(400, str(exc)) from exc
    audit(db, request, p, "target.update", "target", t.id, fields=sorted(data))
    db.commit()
    db.refresh(t)
    return to_out(db, t)


@router.delete("/{target_id}", status_code=204)
def delete_target(target_id: str, request: Request, p: Principal = Depends(analyst),
                  db: Session = Depends(get_db)) -> None:
    t = get_target(db, p, target_id)
    if db.scalar(select(Scan.id).where(Scan.target_id == t.id,
                                       Scan.status.in_(["pending", "queued", "running"]))):
        raise HTTPException(409, "Cancel active scans before deleting the target")
    audit(db, request, p, "target.delete", "target", t.id, name=t.name)
    db.delete(t)
    db.commit()


# ---------- authorization ----------
@router.get("/{target_id}/authorizations", response_model=list[AuthorizationOut])
def list_authorizations(target_id: str, p: Principal = Depends(viewer),
                        db: Session = Depends(get_db)) -> list[TargetAuthorization]:
    return list(get_target(db, p, target_id).authorizations)


@router.post("/{target_id}/authorizations", response_model=AuthorizationOut, status_code=201)
def authorize(target_id: str, body: AuthorizationIn, request: Request,
              p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> TargetAuthorization:
    t = get_target(db, p, target_id)
    if body.valid_until and body.valid_until.replace(tzinfo=body.valid_until.tzinfo or UTC) <= \
            datetime.now(UTC):
        raise HTTPException(400, "valid_until must be in the future")
    now = datetime.now(UTC)
    for old in t.authorizations:  # superseded by the new attestation
        if old.revoked_at is None:
            old.revoked_at = now
    a = TargetAuthorization(target_id=t.id, confirmed_by_id=p.user.id,
                            authorized_by=body.authorized_by, statement=body.statement,
                            scope_snapshot=svc.scope_snapshot(t), valid_until=body.valid_until)
    db.add(a)
    db.flush()
    audit(db, request, p, "target.authorize", "target", t.id, authorized_by=body.authorized_by,
          scope=svc.scope_snapshot(t))
    db.commit()
    db.refresh(a)
    return a


@router.delete("/{target_id}/authorizations/{auth_id}", status_code=204)
def revoke_authorization(target_id: str, auth_id: str, request: Request,
                         p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> None:
    t = get_target(db, p, target_id)
    a = next((x for x in t.authorizations if x.id == auth_id), None)
    if a is None:
        raise HTTPException(404, "Authorization not found")
    a.revoked_at = datetime.now(UTC)
    audit(db, request, p, "target.authorization_revoked", "target", t.id)
    db.commit()


# ---------- authentication profiles ----------
def _profile_out(pr: AuthenticationProfile) -> AuthProfileOut:
    out = AuthProfileOut.model_validate(pr)
    out.has_secret = bool(pr.encrypted_secret)
    return out


@router.get("/{target_id}/auth-profiles", response_model=list[AuthProfileOut])
def list_profiles(target_id: str, p: Principal = Depends(viewer),
                  db: Session = Depends(get_db)) -> list[AuthProfileOut]:
    return [_profile_out(x) for x in get_target(db, p, target_id).auth_profiles]


@router.post("/{target_id}/auth-profiles", response_model=AuthProfileOut, status_code=201)
def create_profile(target_id: str, body: AuthProfileIn, request: Request,
                   p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> AuthProfileOut:
    t = get_target(db, p, target_id)
    if any(x.name == body.name for x in t.auth_profiles):
        raise HTTPException(409, "A profile with this name already exists")
    if body.auth_type.value != "none" and not body.secret:
        raise HTTPException(400, "A secret is required for this authentication type")
    if body.header_name and any(c in body.header_name for c in "\r\n: "):
        raise HTTPException(400, "Invalid header name")
    pr = AuthenticationProfile(target_id=t.id, name=body.name, role_label=body.role_label,
                               privilege_level=body.privilege_level,
                               auth_type=body.auth_type.value, header_name=body.header_name,
                               location=body.location, is_default=body.is_default)
    svc.set_secret(pr, body.secret, body.username)
    if body.is_default:
        for other in t.auth_profiles:
            other.is_default = False
    db.add(pr)
    db.flush()
    audit(db, request, p, "auth_profile.create", "target", t.id, profile=body.name)
    db.commit()
    return _profile_out(pr)


@router.patch("/{target_id}/auth-profiles/{profile_id}", response_model=AuthProfileOut)
def update_profile(target_id: str, profile_id: str, body: AuthProfileUpdateIn, request: Request,
                   p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> AuthProfileOut:
    t = get_target(db, p, target_id)
    pr = next((x for x in t.auth_profiles if x.id == profile_id), None)
    if pr is None:
        raise HTTPException(404, "Profile not found")
    data = body.model_dump(exclude_unset=True)
    secret, username = data.pop("secret", None), data.pop("username", None)
    for k, v in data.items():
        if v is not None:
            setattr(pr, k, v)
    if secret is not None or username is not None:
        svc.set_secret(pr, secret, username)
    if body.is_default:
        for other in t.auth_profiles:
            other.is_default = other.id == pr.id
    audit(db, request, p, "auth_profile.update", "target", t.id, profile=pr.name,
          rotated=secret is not None)
    db.commit()
    return _profile_out(pr)


@router.delete("/{target_id}/auth-profiles/{profile_id}", status_code=204)
def delete_profile(target_id: str, profile_id: str, request: Request,
                   p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> None:
    t = get_target(db, p, target_id)
    pr = next((x for x in t.auth_profiles if x.id == profile_id), None)
    if pr is None:
        raise HTTPException(404, "Profile not found")
    audit(db, request, p, "auth_profile.delete", "target", t.id, profile=pr.name)
    db.delete(pr)
    db.commit()


# ---------- endpoints ----------
@router.get("/{target_id}/endpoints", response_model=PageOut[EndpointOut])
def list_endpoints(target_id: str, page: Page = Depends(pagination),
                   q: str | None = Query(None, max_length=200), method: str | None = None,
                   tag: str | None = None, p: Principal = Depends(viewer),
                   db: Session = Depends(get_db)) -> PageOut[EndpointOut]:
    t = get_target(db, p, target_id)
    stmt = select(Endpoint).where(Endpoint.target_id == t.id)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Endpoint.path.ilike(like), Endpoint.name.ilike(like),
                              Endpoint.summary.ilike(like)))
    if method:
        stmt = stmt.where(Endpoint.method == method.upper())
    rows = list(db.scalars(stmt.order_by(Endpoint.path, Endpoint.method)))
    if tag:
        rows = [e for e in rows if tag in (e.tags or [])]
    total = len(rows)
    rows = rows[page.offset: page.offset + page.page_size]
    counts = dict(db.execute(select(Finding.endpoint_id, func.count()).where(
        Finding.target_id == t.id, Finding.endpoint_id.in_([e.id for e in rows]))
        .group_by(Finding.endpoint_id)).all())
    items = []
    for e in rows:
        out = EndpointOut.model_validate(e)
        out.finding_count = counts.get(e.id, 0)
        items.append(out)
    return PageOut(items=items, total=total, page=page.page, page_size=page.page_size)


@router.post("/{target_id}/endpoints", response_model=EndpointOut, status_code=201)
def create_endpoint(target_id: str, body: EndpointIn, request: Request,
                    p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> Endpoint:
    t = get_target(db, p, target_id)
    if any(e.method == body.method and e.path == body.path for e in t.endpoints):
        raise HTTPException(409, "Endpoint already exists")
    e = Endpoint(target_id=t.id, method=body.method, path=body.path, name=body.name or
                 f"{body.method} {body.path}", summary=body.summary, parameters=body.parameters,
                 example_headers=body.headers, example_body=body.request_body,
                 request_body={"content_type": "application/json"} if body.request_body else None,
                 requires_auth=body.requires_auth, expected_status=body.expected_status,
                 tags=body.tags, source="manual")
    db.add(e)
    db.flush()
    audit(db, request, p, "endpoint.create", "target", t.id, endpoint=f"{e.method} {e.path}")
    db.commit()
    return e


@router.get("/{target_id}/endpoints/{endpoint_id}", response_model=EndpointOut)
def read_endpoint(target_id: str, endpoint_id: str, p: Principal = Depends(viewer),
                  db: Session = Depends(get_db)) -> EndpointOut:
    t = get_target(db, p, target_id)
    e = db.get(Endpoint, endpoint_id)
    if e is None or e.target_id != t.id:
        raise HTTPException(404, "Endpoint not found")
    out = EndpointOut.model_validate(e)
    out.finding_count = db.scalar(select(func.count()).select_from(Finding)
                                  .where(Finding.endpoint_id == e.id)) or 0
    out.last_tested_at = db.scalar(select(func.max(FindingEvidence.created_at)).join(Finding)
                                   .where(Finding.endpoint_id == e.id))
    return out


@router.delete("/{target_id}/endpoints/{endpoint_id}", status_code=204)
def delete_endpoint(target_id: str, endpoint_id: str, request: Request,
                    p: Principal = Depends(analyst), db: Session = Depends(get_db)) -> None:
    t = get_target(db, p, target_id)
    e = db.get(Endpoint, endpoint_id)
    if e is None or e.target_id != t.id:
        raise HTTPException(404, "Endpoint not found")
    audit(db, request, p, "endpoint.delete", "target", t.id, endpoint=f"{e.method} {e.path}")
    db.delete(e)
    db.commit()


def _do_import(db: Session, request: Request, p: Principal, t: Target, content: bytes,
               fmt: str, replace: bool) -> ImportOut:
    limit = get_settings().max_upload_bytes
    if len(content) > limit:
        raise HTTPException(413, f"File exceeds {limit} bytes")
    try:
        if fmt == "postman":
            api = parse_postman(content)
        elif fmt in ("openapi", "swagger"):
            api = parse_openapi(content)
        else:
            api = detect_and_parse(content)
    except ImportErrorInvalid as exc:
        raise HTTPException(422, str(exc)) from exc
    created, updated = svc.apply_import(db, t, api, replace)
    audit(db, request, p, "target.import", "target", t.id, format=api.format,
          created=created, updated=updated)
    db.commit()
    return ImportOut(format=api.format, title=api.title, version=api.version,
                     servers=api.servers, imported=created, updated=updated,
                     warnings=api.warnings[:50])


@router.post("/{target_id}/import", response_model=ImportOut)
def import_spec(target_id: str, body: ImportIn, request: Request, p: Principal = Depends(analyst),
                db: Session = Depends(get_db)) -> ImportOut:
    t = get_target(db, p, target_id)
    return _do_import(db, request, p, t, body.content.encode(), body.format, body.replace)


ALLOWED_UPLOAD_TYPES = {"application/json", "application/yaml", "application/x-yaml",
                        "text/yaml", "text/x-yaml", "text/plain", "application/octet-stream", ""}


@router.post("/{target_id}/import/file", response_model=ImportOut)
async def import_file(target_id: str, request: Request, file: UploadFile = File(...),
                      fmt: str = Query("auto", alias="format",
                                       pattern="^(auto|openapi|swagger|postman)$"),
                      replace: bool = False, p: Principal = Depends(analyst),
                      db: Session = Depends(get_db)) -> ImportOut:
    t = get_target(db, p, target_id)
    name = (file.filename or "").lower()
    if not name.endswith((".json", ".yaml", ".yml")):
        raise HTTPException(415, "Upload a .json, .yaml or .yml file")
    if (file.content_type or "").split(";")[0] not in ALLOWED_UPLOAD_TYPES:
        raise HTTPException(415, f"Unsupported content type {file.content_type}")
    limit = get_settings().max_upload_bytes
    content = await file.read(limit + 1)  # never read more than the limit
    return _do_import(db, request, p, t, content, fmt, replace)


@router.get("/{target_id}/scans", response_model=list[ScanOut])
def target_scans(target_id: str, limit: int = Query(20, ge=1, le=200),
                 p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[Scan]:
    t = get_target(db, p, target_id)
    return list(db.scalars(select(Scan).where(Scan.target_id == t.id)
                           .order_by(Scan.created_at.desc()).limit(limit)))

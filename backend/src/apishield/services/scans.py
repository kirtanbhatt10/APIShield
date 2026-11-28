"""Scan creation (with authorization gate), execution and persistence."""

from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from apishield.core.config import get_settings
from apishield.core.database import session_scope
from apishield.engine.assemble import ScanPlan, execute
from apishield.engine.base import ScanOptions
from apishield.engine.http import ClientLimits
from apishield.engine.registry import BUILTIN_PROFILES, PROFILE_ORDER, all_scanners
from apishield.models import AuthenticationProfile, Scan, ScanLog, ScanProfile, Target
from apishield.models.enums import ScanStatus
from apishield.security.redaction import redact_text
from apishield.services import findings as findings_service
from apishield.services.targets import (
    authorization_state,
    build_auth_context,
    default_hosts,
    endpoint_to_spec,
    scope_snapshot,
)

ACTIVE = (ScanStatus.PENDING.value, ScanStatus.QUEUED.value, ScanStatus.RUNNING.value)


class ScanRequestError(ValueError):
    def __init__(self, message: str, code: int = 400) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class ResolvedProfile:
    slug: str
    level: str
    categories: list[str]
    intrusive: bool


def resolve_profile(db: Session, workspace_id: str, slug: str) -> ResolvedProfile:
    if slug in BUILTIN_PROFILES:
        p = BUILTIN_PROFILES[slug]
        return ResolvedProfile(slug, p.level, [], p.intrusive)
    custom = db.scalar(select(ScanProfile).where(ScanProfile.workspace_id == workspace_id,
                                                 ScanProfile.slug == slug))
    if custom is None:
        raise ScanRequestError(f"Unknown scan profile '{slug}'", 404)
    level = custom.base_level if custom.base_level in PROFILE_ORDER else "standard"
    return ResolvedProfile(custom.slug, level, list(custom.categories), custom.intrusive)


def create_scan(db: Session, *, workspace_id: str, user_id: str | None, target: Target,
                profile_slug: str, categories: list[str] | None, auth_profile_ids: list[str] | None,
                intrusive_confirmed: bool, options: dict[str, Any], source: str = "api") -> Scan:
    if not target.enabled:
        raise ScanRequestError("Target is disabled")
    authorized, current = authorization_state(target)
    if not authorized:
        raise ScanRequestError("Active scanning requires a recorded authorization for this "
                               "target. Confirm you own or are permitted to test it first.", 403)
    if not current:
        raise ScanRequestError("The target's scope changed after authorization was recorded. "
                               "Re-confirm authorization for the current scope.", 403)
    if target.lab_mode and not get_settings().allow_private_targets:
        raise ScanRequestError("Lab mode targets require APISHIELD_ALLOW_PRIVATE_TARGETS=true on "
                               "this instance (isolated environments only).", 403)
    profile = resolve_profile(db, workspace_id, profile_slug)
    known = all_scanners()
    cats = list(categories or profile.categories)
    valid_names = set(known) | {c.category.value for c in known.values()}
    unknown = [c for c in cats if c not in valid_names]
    if unknown:
        raise ScanRequestError(f"Unknown scanner categories: {unknown}")
    if intrusive_confirmed and profile.level != "comprehensive":
        raise ScanRequestError("Intrusive tests are only available in comprehensive scans")
    if db.scalar(select(Scan.id).where(Scan.target_id == target.id, Scan.status.in_(ACTIVE))):
        raise ScanRequestError("A scan is already active for this target", 409)

    profiles = list(target.auth_profiles)
    if auth_profile_ids is not None:
        by_id = {p.id: p for p in profiles}
        missing = [i for i in auth_profile_ids if i not in by_id]
        if missing:
            raise ScanRequestError(f"Unknown authentication profiles: {missing}")
        profiles = [by_id[i] for i in auth_profile_ids]
    profiles.sort(key=lambda p: (not p.is_default, p.privilege_level, p.name))

    auth = target.active_authorization(datetime.now(UTC))
    config = {
        "scope": scope_snapshot(target),
        "default_headers": dict(target.default_headers or {}),
        "auth_profile_ids": [p.id for p in profiles],
        "level": profile.level,
        "options": options,
    }
    scan = Scan(target_id=target.id, workspace_id=workspace_id, requested_by_id=user_id,
                authorization_id=auth.id if auth else None, profile_slug=profile.slug,
                categories=cats, status=ScanStatus.PENDING.value, config=config,
                intrusive_confirmed=intrusive_confirmed, source=source)
    db.add(scan)
    db.flush()
    db.add(ScanLog(scan_id=scan.id, level="info",
                   message=f"Scan created with profile '{profile.slug}' by {source}"))
    return scan


class _ScanIO:
    """Thread-safe, throttled DB writes for logs/progress and cancellation polling."""

    def __init__(self, scan_id: str, cancel_event: threading.Event | None) -> None:
        self.scan_id = scan_id
        self.cancel_event = cancel_event
        self._last_poll = 0.0
        self._cancelled = False
        self._last_progress = 0.0
        self._pending: list[ScanLog] = []

    def log(self, level: str, message: str) -> None:
        self._pending.append(ScanLog(scan_id=self.scan_id, level=level,
                                     message=redact_text(message, 2000)))
        if len(self._pending) >= 10 or level in ("warning", "error"):
            self.flush()

    def flush(self) -> None:
        if not self._pending:
            return
        with session_scope() as db:
            db.add_all(self._pending)
        self._pending = []

    def progress(self, value: float, step: str) -> None:
        now = time.monotonic()
        if now - self._last_progress < 0.5 and value < 1.0:
            return
        self._last_progress = now
        with session_scope() as db:
            db.execute(update(Scan).where(Scan.id == self.scan_id).values(
                progress=round(min(value, 1.0) * 100, 1), current_step=step[:200]))

    def should_stop(self) -> bool:
        if self._cancelled or (self.cancel_event and self.cancel_event.is_set()):
            return True
        now = time.monotonic()
        if now - self._last_poll > 1.0:
            self._last_poll = now
            with session_scope() as db:
                self._cancelled = bool(db.scalar(select(Scan.cancel_requested)
                                                 .where(Scan.id == self.scan_id)))
        return self._cancelled


def build_plan(db: Session, scan: Scan) -> ScanPlan:
    target = db.get(Target, scan.target_id)
    assert target is not None
    scope = scan.config["scope"]  # frozen at creation: later edits never widen a running scan
    opts = scan.config.get("options") or {}
    profiles = [p for pid in scan.config.get("auth_profile_ids", [])
                if (p := db.get(AuthenticationProfile, pid)) is not None]
    spec = target.spec_document
    return ScanPlan(
        base_url=scope["base_url"],
        endpoints=[endpoint_to_spec(e) for e in target.endpoints],
        allowed_hosts=scope["allowed_hosts"] or default_hosts(scope["base_url"]),
        allowed_ports=scope["allowed_ports"], allowed_paths=scope["allowed_paths"],
        denied_paths=scope["denied_paths"], allowed_methods=scope["allowed_methods"],
        lab_mode=scope["lab_mode"],
        limits=ClientLimits(max_requests=scope["max_requests"],
                            max_concurrency=scope["max_concurrency"],
                            rate_limit_rps=scope["rate_limit_rps"],
                            timeout=scope["request_timeout"]),
        max_duration=scope["max_duration_seconds"],
        auth_contexts=[build_auth_context(p) for p in profiles],
        default_headers=scan.config.get("default_headers") or {},
        options=ScanOptions(profile=scan.config.get("level", "standard"),
                            categories=set(scan.categories or []),
                            intrusive_confirmed=scan.intrusive_confirmed,
                            ssrf_callback_url=opts.get("ssrf_callback_url"),
                            object_ids=opts.get("object_ids") or {},
                            sensitive_flows=opts.get("sensitive_flows") or []),
        spec=spec, spec_servers=list(target.spec_servers or []))


def execute_scan(scan_id: str, cancel_event: threading.Event | None = None,
                 **engine_kwargs: Any) -> None:
    """Run a scan to completion (blocking). Safe to call from a worker thread or process."""
    io = _ScanIO(scan_id, cancel_event)
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or ScanStatus(scan.status).is_terminal:
            return
        if scan.cancel_requested:
            scan.status, scan.finished_at = ScanStatus.CANCELLED.value, datetime.now(UTC)
            return
        scan.status = ScanStatus.RUNNING.value
        scan.started_at = datetime.now(UTC)
        try:
            plan = build_plan(db, scan)
        except Exception as exc:
            scan.status = ScanStatus.FAILED.value
            scan.error = f"Could not prepare scan: {redact_text(str(exc), 500)}"
            scan.finished_at = datetime.now(UTC)
            return
    try:
        result = asyncio.run(execute(plan, log=io.log, progress=io.progress,
                                     should_stop=io.should_stop, **engine_kwargs))
    except Exception as exc:
        io.log("error", f"Scan failed: {type(exc).__name__}: {exc}")
        io.flush()
        with session_scope() as db:
            scan = db.get(Scan, scan_id)
            if scan:
                scan.status = ScanStatus.FAILED.value
                scan.error = redact_text(f"{type(exc).__name__}: {exc}", 1000)
                scan.finished_at = datetime.now(UTC)
        return
    for note in result.notes:
        io.log("warning", note)
    for sid, err in result.scanner_errors.items():
        io.log("error", f"{sid}: {err}")
    io.flush()
    with session_scope() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        persisted = findings_service.persist_findings(db, scan, result.findings)
        scan.findings_count = len(persisted)
        scan.requests_made = result.requests_made
        scan.requests_blocked = result.requests_blocked
        scan.endpoints_tested = result.endpoints_tested
        scan.security_score = result.security_score
        scan.progress = 100.0
        scan.current_step = "Finished"
        scan.finished_at = datetime.now(UTC)
        scan.status = (ScanStatus.CANCELLED.value if result.status == "cancelled"
                       else ScanStatus.COMPLETED.value)
        db.add(ScanLog(scan_id=scan_id, level="info",
                       message=f"Scan {scan.status}: {len(persisted)} findings, "
                               f"{result.requests_made} requests, "
                               f"{result.requests_blocked} blocked by scope, "
                               f"{result.duration_seconds}s"))


def recover_interrupted() -> int:
    """Mark scans left running by a crashed/restarted process as failed."""
    with session_scope() as db:
        res = db.execute(update(Scan).where(Scan.status.in_(
            [ScanStatus.RUNNING.value, ScanStatus.QUEUED.value, ScanStatus.PENDING.value]))
            .values(status=ScanStatus.FAILED.value, finished_at=datetime.now(UTC),
                    error="Interrupted: the worker stopped before the scan finished"))
        return res.rowcount or 0  # type: ignore[attr-defined]

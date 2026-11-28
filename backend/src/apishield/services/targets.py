"""Target, scope, credential and endpoint services."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from apishield.core.security import CredentialCipher
from apishield.engine.models import ANONYMOUS, AuthContext, EndpointSpec
from apishield.importers.openapi import ImportedAPI
from apishield.models import AuthenticationProfile, Endpoint, Finding, Scan, Target
from apishield.models.enums import AuthType, FindingStatus
from apishield.security.redaction import mask_secret
from apishield.security.scope import ScopePolicy, normalise_host

SCOPE_KEYS = ("base_url", "allowed_hosts", "allowed_ports", "allowed_paths", "denied_paths",
              "allowed_methods", "max_requests", "max_concurrency", "request_timeout",
              "max_duration_seconds", "rate_limit_rps", "lab_mode")


def default_hosts(base_url: str) -> list[str]:
    host = urlsplit(base_url).hostname
    return [normalise_host(host)] if host else []


def default_ports(base_url: str) -> list[int]:
    parts = urlsplit(base_url)
    return [parts.port or (443 if parts.scheme == "https" else 80)]


def scope_snapshot(target: Target) -> dict[str, Any]:
    return {k: getattr(target, k) for k in SCOPE_KEYS}


def validate_scope(target: Target) -> None:
    """Raise ValueError if the base URL itself is not inside the target's own scope."""
    policy = ScopePolicy(allowed_hosts=target.allowed_hosts or default_hosts(target.base_url),
                         allowed_ports=target.allowed_ports, allowed_paths=target.allowed_paths,
                         denied_paths=target.denied_paths,
                         allowed_methods=frozenset(target.allowed_methods),
                         allow_private=True)
    from apishield.security.scope import ScopeGuard, ScopeViolation

    try:
        ScopeGuard(policy).check_static(target.base_url, "GET")
    except ScopeViolation as exc:
        raise ValueError(f"Base URL is outside the configured scope: {exc.reason}") from exc


def authorization_state(target: Target) -> tuple[bool, bool]:
    """(has active authorization, authorization still matches current scope)."""
    auth = target.active_authorization(datetime.now(UTC))
    if auth is None:
        return False, False
    return True, auth.scope_snapshot == scope_snapshot(target)


def target_stats(db: Session, target: Target) -> dict[str, Any]:
    endpoints = db.scalar(select(func.count()).select_from(Endpoint)
                          .where(Endpoint.target_id == target.id)) or 0
    open_statuses = [s.value for s in FindingStatus if s.is_open]
    open_f = db.scalar(select(func.count()).select_from(Finding).where(
        Finding.target_id == target.id, Finding.status.in_(open_statuses))) or 0
    last = db.scalar(select(func.max(Scan.created_at)).where(Scan.target_id == target.id))
    authorized, current = authorization_state(target)
    return {"endpoint_count": endpoints, "open_findings": open_f, "last_scan_at": last,
            "authorized": authorized, "authorization_current": current}


# ---------- credentials ----------
def set_secret(profile: AuthenticationProfile, secret: str | None, username: str | None) -> None:
    cipher = CredentialCipher()
    if secret is not None:
        profile.encrypted_secret = cipher.encrypt(secret) if secret else None
        profile.secret_hint = mask_secret(secret) if secret else ""
        profile.rotated_at = datetime.now(UTC)
    if username is not None:
        profile.encrypted_username = cipher.encrypt(username) if username else None


def build_auth_context(profile: AuthenticationProfile) -> AuthContext:
    """Decrypt a stored profile into an engine AuthContext (secrets stay in memory only)."""
    cipher = CredentialCipher()
    secret = cipher.decrypt(profile.encrypted_secret) if profile.encrypted_secret else None
    username = cipher.decrypt(profile.encrypted_username) if profile.encrypted_username else None
    kind = profile.auth_type
    base: dict[str, Any] = {"name": profile.name, "role": profile.role_label,
                            "privilege": profile.privilege_level, "auth_type": kind}
    if kind == AuthType.NONE.value or (not secret and kind != AuthType.BASIC.value):
        return AuthContext(name=profile.name, role=profile.role_label, privilege=0,
                           auth_type="none")
    if kind in (AuthType.BEARER.value, AuthType.JWT.value, AuthType.OAUTH2.value):
        header = profile.header_name or "Authorization"
        prefix = "Bearer " if header.lower() == "authorization" else ""
        return AuthContext(**base, headers={header: prefix + (secret or "")}, secret=secret,
                           secret_header=header, secret_prefix=prefix)
    if kind == AuthType.API_KEY.value:
        name = profile.header_name or "X-API-Key"
        if profile.location == "query":
            return AuthContext(**base, query={name: secret or ""}, secret=secret,
                               secret_header=name)
        return AuthContext(**base, headers={name: secret or ""}, secret=secret,
                           secret_header=name)
    if kind == AuthType.BASIC.value:
        raw = base64.b64encode(f"{username or ''}:{secret or ''}".encode()).decode()
        return AuthContext(**base, headers={"Authorization": "Basic " + raw}, secret=None)
    if kind == AuthType.CUSTOM_HEADER.value:
        name = profile.header_name or "X-Auth-Token"
        return AuthContext(**base, headers={name: secret or ""}, secret=secret,
                           secret_header=name)
    return ANONYMOUS


# ---------- endpoints ----------
def endpoint_to_spec(e: Endpoint) -> EndpointSpec:
    return EndpointSpec(method=e.method, path=e.path, id=e.id, name=e.name, summary=e.summary,
                        parameters=list(e.parameters or []), request_body=e.request_body,
                        responses=dict(e.responses or {}), security=e.security,
                        requires_auth=e.requires_auth, deprecated=e.deprecated,
                        tags=list(e.tags or []), example_body=e.example_body,
                        example_headers=dict(e.example_headers or {}))


def apply_import(db: Session, target: Target, api: ImportedAPI, replace: bool) -> tuple[int, int]:
    existing = {(e.method, e.path): e for e in target.endpoints}
    if replace:
        for e in list(target.endpoints):
            if (e.method, e.path) not in {(s.method, s.path) for s in api.endpoints}:
                db.delete(e)
    created = updated = 0
    for spec in api.endpoints:
        row = existing.get((spec.method, spec.path))
        values = dict(name=spec.name, summary=spec.summary, parameters=spec.parameters,
                      request_body=spec.request_body, responses=spec.responses,
                      security=spec.security, requires_auth=spec.requires_auth,
                      deprecated=spec.deprecated, tags=spec.tags, source=api.format,
                      example_body=spec.example_body, example_headers=spec.example_headers,
                      operation_id=spec.name if api.format != "postman" else None)
        if row is None:
            db.add(Endpoint(target_id=target.id, method=spec.method, path=spec.path, **values))
            created += 1
        else:
            for k, v in values.items():
                setattr(row, k, v)
            updated += 1
    target.spec_format = api.format
    target.spec_title = api.title
    target.spec_version = api.version
    target.spec_servers = api.servers[:20]
    target.spec_document = api.raw if api.format in ("openapi", "swagger") else None
    if target.target_type in ("base_url", "manual"):
        target.target_type = api.format if api.format != "openapi" else "openapi"
    return created, updated

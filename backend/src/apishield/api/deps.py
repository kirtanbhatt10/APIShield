"""Request dependencies: authentication (JWT or API key), RBAC, pagination, audit, rate limits."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import jwt
from fastapi import Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from apishield.core.database import get_db
from apishield.core.security import API_KEY_PREFIX, decode_access_token, hash_api_key
from apishield.models import APIKey, AuditLog, User
from apishield.models.enums import Role

ROLE_RANK = {Role.VIEWER.value: 0, Role.ANALYST.value: 1, Role.ADMIN.value: 2}


@dataclass
class Principal:
    user: User
    via: str  # jwt | api_key
    api_key_id: str | None = None

    @property
    def workspace_id(self) -> str:
        return self.user.workspace_id

    def has_role(self, role: Role) -> bool:
        return ROLE_RANK.get(self.user.role, -1) >= ROLE_RANK[role.value]


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail,
                         headers={"WWW-Authenticate": "Bearer"})


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    header = request.headers.get("authorization", "")
    api_key = request.headers.get("x-api-key")
    token = header[7:].strip() if header.lower().startswith("bearer ") else None
    if token and token.startswith(API_KEY_PREFIX):
        api_key, token = token, None
    if api_key:
        key = db.scalar(select(APIKey).where(APIKey.key_hash == hash_api_key(api_key)))
        now = datetime.now(UTC)
        if not key or key.revoked_at or (key.expires_at and key.expires_at <= now):
            raise _unauthorized("Invalid API key")
        user = db.get(User, key.user_id)
        if not user or not user.is_active:
            raise _unauthorized("Invalid API key")
        if not key.last_used_at or (now - key.last_used_at).total_seconds() > 60:
            key.last_used_at = now
            db.commit()
        return Principal(user, "api_key", key.id)
    if token:
        try:
            claims = decode_access_token(token)
        except jwt.PyJWTError as exc:
            raise _unauthorized("Invalid or expired token") from exc
        user = db.get(User, claims["sub"])
        if not user or not user.is_active:
            raise _unauthorized()
        return Principal(user, "jwt")
    raise _unauthorized()


def require(role: Role) -> Callable[[Principal], Principal]:
    def checker(principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.has_role(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role '{role.value}'")
        return principal

    return checker


viewer = require(Role.VIEWER)
analyst = require(Role.ANALYST)
admin = require(Role.ADMIN)


@dataclass
class Page:
    page: int
    page_size: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def pagination(page: int = Query(1, ge=1, le=100000),
               page_size: int = Query(25, ge=1, le=200)) -> Page:
    return Page(page, page_size)


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def audit(db: Session, request: Request | None, principal: Principal | None, action: str,
          resource_type: str = "", resource_id: str | None = None,
          **details: object) -> None:
    db.add(AuditLog(
        workspace_id=principal.workspace_id if principal else None,
        actor_id=principal.user.id if principal else None,
        action=action, resource_type=resource_type, resource_id=resource_id,
        ip_address=client_ip(request) if request else None,
        details={k: v for k, v in details.items() if v is not None},
    ))


class SlidingWindowLimiter:
    """Small in-process limiter (per key). Use a gateway/Redis limiter for multi-instance."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


auth_limiter = SlidingWindowLimiter(limit=10, window_seconds=60)
api_limiter = SlidingWindowLimiter(limit=600, window_seconds=60)

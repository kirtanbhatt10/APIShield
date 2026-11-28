"""Registration, login, current user, password change, API keys and user administration."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from apishield.api.deps import (
    Principal,
    admin,
    audit,
    auth_limiter,
    client_ip,
    get_principal,
    viewer,
)
from apishield.core.config import get_settings
from apishield.core.database import get_db
from apishield.core.security import (
    create_access_token,
    generate_api_key,
    hash_password,
    verify_password,
)
from apishield.models import APIKey, User, UserSettings, Workspace
from apishield.models.enums import Role
from apishield.schemas import (
    APIKeyCreatedOut,
    APIKeyIn,
    APIKeyOut,
    LoginIn,
    PasswordChangeIn,
    RegisterIn,
    TokenOut,
    UserCreateIn,
    UserOut,
    UserUpdateIn,
)

router = APIRouter(tags=["auth"])
LOCK_AFTER = 5
LOCK_MINUTES = 15
# Constant-cost dummy hash so unknown emails take as long as wrong passwords.
_DUMMY_HASH = hash_password("apishield-timing-equaliser")


def _rate_limit(request: Request, key: str) -> None:
    if not auth_limiter.hit(f"{client_ip(request)}:{key}"):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many attempts, slow down",
                            headers={"Retry-After": "60"})


def _token(user: User) -> TokenOut:
    minutes = get_settings().access_token_minutes
    return TokenOut(access_token=create_access_token(user.id, {"role": user.role}),
                    expires_in=minutes * 60)


@router.post("/auth/register", response_model=TokenOut, status_code=201)
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    _rate_limit(request, "register")
    first_user = (db.scalar(select(func.count()).select_from(User)) or 0) == 0
    if not get_settings().allow_registration and not first_user:
        raise HTTPException(403, "Self-registration is disabled; ask an administrator")
    email = body.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    ws = Workspace(name=body.workspace_name)
    db.add(ws)
    db.flush()
    user = User(workspace_id=ws.id, email=email, full_name=body.full_name,
                password_hash=hash_password(body.password), role=Role.ADMIN.value)
    db.add(user)
    db.flush()
    db.add(UserSettings(user_id=user.id))
    audit(db, request, Principal(user, "jwt"), "auth.register", "user", user.id)
    db.commit()
    return _token(user)


@router.post("/auth/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    _rate_limit(request, "login")
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    now = datetime.now(UTC)
    if user is None:
        verify_password(body.password, _DUMMY_HASH)
        raise HTTPException(401, "Invalid email or password")
    if user.locked_until and user.locked_until > now:
        raise HTTPException(423, "Account temporarily locked after repeated failures")
    if not verify_password(body.password, user.password_hash) or not user.is_active:
        user.failed_logins += 1
        if user.failed_logins >= LOCK_AFTER:
            user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
            user.failed_logins = 0
        audit(db, request, None, "auth.login_failed", "user", user.id)
        db.commit()
        raise HTTPException(401, "Invalid email or password")
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    audit(db, request, Principal(user, "jwt"), "auth.login", "user", user.id)
    db.commit()
    return _token(user)


@router.post("/auth/logout", status_code=204)
def logout(request: Request, p: Principal = Depends(get_principal),
           db: Session = Depends(get_db)) -> None:
    # Access tokens are short-lived and kept in memory by the dashboard; logout is recorded.
    audit(db, request, p, "auth.logout", "user", p.user.id)
    db.commit()


@router.get("/auth/me", response_model=UserOut)
def me(p: Principal = Depends(get_principal)) -> User:
    return p.user


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordChangeIn, request: Request,
                    p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> None:
    _rate_limit(request, "password")
    user = db.get(User, p.user.id)
    assert user is not None
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    audit(db, request, p, "auth.password_changed", "user", user.id)
    db.commit()


# ---------- API keys ----------
@router.get("/api-keys", response_model=list[APIKeyOut])
def list_keys(p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[APIKey]:
    return list(db.scalars(select(APIKey).where(APIKey.user_id == p.user.id)
                           .order_by(APIKey.created_at.desc())))


@router.post("/api-keys", response_model=APIKeyCreatedOut, status_code=201)
def create_key(body: APIKeyIn, request: Request, p: Principal = Depends(viewer),
               db: Session = Depends(get_db)) -> APIKeyCreatedOut:
    if p.via == "api_key":
        raise HTTPException(403, "API keys cannot create other API keys")
    raw, prefix, digest = generate_api_key()
    expires = (datetime.now(UTC) + timedelta(days=body.expires_in_days)
               if body.expires_in_days else None)
    key = APIKey(user_id=p.user.id, name=body.name, prefix=prefix, key_hash=digest,
                 expires_at=expires)
    db.add(key)
    db.flush()
    audit(db, request, p, "api_key.create", "api_key", key.id, name=body.name)
    db.commit()
    return APIKeyCreatedOut(**APIKeyOut.model_validate(key).model_dump(), key=raw)


@router.delete("/api-keys/{key_id}", status_code=204)
def revoke_key(key_id: str, request: Request, p: Principal = Depends(viewer),
               db: Session = Depends(get_db)) -> None:
    key = db.get(APIKey, key_id)
    if not key or key.user_id != p.user.id:
        raise HTTPException(404, "API key not found")
    key.revoked_at = datetime.now(UTC)
    audit(db, request, p, "api_key.revoke", "api_key", key.id)
    db.commit()


# ---------- user administration ----------
@router.get("/users", response_model=list[UserOut])
def list_users(p: Principal = Depends(admin), db: Session = Depends(get_db)) -> list[User]:
    return list(db.scalars(select(User).where(User.workspace_id == p.workspace_id)
                           .order_by(User.created_at)))


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreateIn, request: Request, p: Principal = Depends(admin),
                db: Session = Depends(get_db)) -> User:
    email = body.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    user = User(workspace_id=p.workspace_id, email=email, full_name=body.full_name,
                password_hash=hash_password(body.password), role=body.role.value)
    db.add(user)
    db.flush()
    db.add(UserSettings(user_id=user.id))
    audit(db, request, p, "user.create", "user", user.id, role=body.role.value)
    db.commit()
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: str, body: UserUpdateIn, request: Request,
                p: Principal = Depends(admin), db: Session = Depends(get_db)) -> User:
    user = db.get(User, user_id)
    if not user or user.workspace_id != p.workspace_id:
        raise HTTPException(404, "User not found")
    if user.id == p.user.id and (body.role not in (None, Role.ADMIN) or body.is_active is False):
        raise HTTPException(400, "You cannot demote or deactivate yourself")
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(user, k, v.value if isinstance(v, Role) else v)
    audit(db, request, p, "user.update", "user", user.id,
          **{k: str(v) for k, v in changes.items()})
    db.commit()
    return user

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any, ClassVar

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from apishield.core.database import Base, Timestamps, UTCDateTime, UUIDPk
from apishield.models.enums import AuthType, TargetType

if TYPE_CHECKING:
    from apishield.models.scan import Scan
    from apishield.models.user import Workspace


class Target(UUIDPk, Timestamps, Base):
    __tablename__ = "targets"
    __table_args__ = (UniqueConstraint("workspace_id", "name", name="uq_target_workspace_name"),)

    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"),
                                              index=True)
    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    target_type: Mapped[str] = mapped_column(String(20), default=TargetType.BASE_URL.value)
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    environment: Mapped[str] = mapped_column(String(40), default="development")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    default_headers: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)

    # --- scope (never expanded automatically) ---
    allowed_hosts: Mapped[list[str]] = mapped_column(JSON, default=list)
    allowed_ports: Mapped[list[int]] = mapped_column(JSON, default=list)
    allowed_paths: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["/*"])
    denied_paths: Mapped[list[str]] = mapped_column(JSON, default=list)
    allowed_methods: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"])
    max_requests: Mapped[int] = mapped_column(Integer, default=500)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=4)
    request_timeout: Mapped[float] = mapped_column(Float, default=10.0)
    max_duration_seconds: Mapped[int] = mapped_column(Integer, default=900)
    rate_limit_rps: Mapped[float] = mapped_column(Float, default=5.0)
    lab_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # --- imported spec metadata ---
    spec_format: Mapped[str | None] = mapped_column(String(20))
    spec_title: Mapped[str | None] = mapped_column(String(300))
    spec_version: Mapped[str | None] = mapped_column(String(50))
    spec_servers: Mapped[list[str]] = mapped_column(JSON, default=list)
    spec_document: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    workspace: Mapped[Workspace] = relationship(back_populates="targets")
    authorizations: Mapped[list[TargetAuthorization]] = relationship(
        back_populates="target", cascade="all, delete-orphan",
        order_by="TargetAuthorization.created_at.desc()")
    auth_profiles: Mapped[list[AuthenticationProfile]] = relationship(
        back_populates="target", cascade="all, delete-orphan")
    endpoints: Mapped[list[Endpoint]] = relationship(back_populates="target",
                                                     cascade="all, delete-orphan")
    scans: Mapped[list[Scan]] = relationship(back_populates="target",
                                             cascade="all, delete-orphan")

    SCOPE_DEFAULTS: ClassVar[dict[str, Any]] = {
        "allowed_hosts": list, "allowed_ports": list, "allowed_paths": lambda: ["/*"],
        "denied_paths": list, "default_headers": dict, "spec_servers": list,
        "allowed_methods": lambda: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
        "max_requests": lambda: 500, "max_concurrency": lambda: 4, "request_timeout": lambda: 10.0,
        "max_duration_seconds": lambda: 900, "rate_limit_rps": lambda: 5.0,
        "lab_mode": lambda: False, "enabled": lambda: True,
    }

    def __init__(self, **kwargs: Any) -> None:
        # Apply defaults at construction so scope validation works before the first flush.
        for key, factory in self.SCOPE_DEFAULTS.items():
            kwargs.setdefault(key, factory())
        super().__init__(**kwargs)

    def active_authorization(self, now: datetime) -> TargetAuthorization | None:
        for a in self.authorizations:
            if a.revoked_at is None and (a.valid_until is None or a.valid_until > now):
                return a
        return None


class TargetAuthorization(UUIDPk, Timestamps, Base):
    """Operator's explicit attestation that they own / are permitted to test the target."""

    __tablename__ = "target_authorizations"

    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"),
                                           index=True)
    confirmed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id",
                                                                   ondelete="SET NULL"))
    authorized_by: Mapped[str] = mapped_column(String(200), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    scope_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    valid_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    target: Mapped[Target] = relationship(back_populates="authorizations")


class AuthenticationProfile(UUIDPk, Timestamps, Base):
    """Credentials for one user context (role) on a target. Secrets are Fernet-encrypted."""

    __tablename__ = "auth_profiles"
    __table_args__ = (UniqueConstraint("target_id", "name", name="uq_auth_profile_name"),)

    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"),
                                           index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    role_label: Mapped[str] = mapped_column(String(60), default="user")
    privilege_level: Mapped[int] = mapped_column(Integer, default=1)  # 0 anon, 1 user, 2 admin
    auth_type: Mapped[str] = mapped_column(String(20), default=AuthType.BEARER.value)
    header_name: Mapped[str | None] = mapped_column(String(120))
    location: Mapped[str] = mapped_column(String(10), default="header")  # header | query
    encrypted_secret: Mapped[str | None] = mapped_column(Text)
    encrypted_username: Mapped[str | None] = mapped_column(Text)
    secret_hint: Mapped[str] = mapped_column(String(32), default="")
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    rotated_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    target: Mapped[Target] = relationship(back_populates="auth_profiles")


class Endpoint(UUIDPk, Timestamps, Base):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("target_id", "method", "path", name="uq_endpoint"),)

    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"),
                                           index=True)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    name: Mapped[str] = mapped_column(String(300), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    operation_id: Mapped[str | None] = mapped_column(String(200))
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    parameters: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    request_body: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    responses: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    security: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON)
    requires_auth: Mapped[bool | None] = mapped_column(Boolean)
    deprecated: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(20), default="manual")
    example_headers: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    example_body: Mapped[str | None] = mapped_column(Text)
    expected_status: Mapped[int | None] = mapped_column(Integer)

    target: Mapped[Target] = relationship(back_populates="endpoints")

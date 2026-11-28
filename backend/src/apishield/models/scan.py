from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from apishield.core.database import Base, Timestamps, UTCDateTime, UUIDPk, utcnow
from apishield.models.enums import ScanStatus

if TYPE_CHECKING:
    from apishield.models.target import Target


class ScanProfile(UUIDPk, Timestamps, Base):
    __tablename__ = "scan_profiles"
    __table_args__ = (Index("uq_scan_profile_slug", "workspace_id", "slug", unique=True),)

    workspace_id: Mapped[str | None] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)  # NULL = built-in
    slug: Mapped[str] = mapped_column(String(60), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    base_level: Mapped[str] = mapped_column(String(20), default="standard")
    categories: Mapped[list[str]] = mapped_column(JSON, default=list)
    intrusive: Mapped[bool] = mapped_column(Boolean, default=False)
    builtin: Mapped[bool] = mapped_column(Boolean, default=False)


class Scan(UUIDPk, Timestamps, Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_target_created", "target_id", "created_at"),)

    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"),
                                           index=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"),
                                              index=True)
    requested_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id",
                                                                   ondelete="SET NULL"))
    authorization_id: Mapped[str | None] = mapped_column(
        ForeignKey("target_authorizations.id", ondelete="SET NULL"))
    profile_slug: Mapped[str] = mapped_column(String(60), nullable=False)
    categories: Mapped[list[str]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default=ScanStatus.PENDING.value, index=True)
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    current_step: Mapped[str] = mapped_column(String(200), default="")
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # frozen scope + limits
    intrusive_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    queued_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    error: Mapped[str | None] = mapped_column(Text)
    requests_made: Mapped[int] = mapped_column(Integer, default=0)
    requests_blocked: Mapped[int] = mapped_column(Integer, default=0)
    endpoints_tested: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    security_score: Mapped[int | None] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(20), default="api")  # api | cli | sdk

    target: Mapped[Target] = relationship(back_populates="scans")
    logs: Mapped[list[ScanLog]] = relationship(back_populates="scan",
                                               cascade="all, delete-orphan",
                                               order_by="ScanLog.created_at")


class ScanLog(UUIDPk, Base):
    __tablename__ = "scan_logs"

    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)
    level: Mapped[str] = mapped_column(String(10), default="info")
    message: Mapped[str] = mapped_column(Text, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="logs")

"""Collection run and adapter status models (no credentials are ever stored)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, CheckConstraint, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import UTCDateTime


class CollectionRun(Base):
    __tablename__ = "collection_runs"
    __table_args__ = (
        CheckConstraint("status IN ('success', 'partial', 'error')", name="status"),
        Index("ix_collection_runs_started_at", "started_at"),
        Index("ix_collection_runs_status_started", "status", "started_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    finished_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    complete: Mapped[bool] = mapped_column(Boolean(), nullable=False, default=False)
    snmp_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ipfix_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    trigger: Mapped[str] = mapped_column(String(32), nullable=False, default="poll")
    warnings: Mapped[list] = mapped_column(JSON(), nullable=False, default=list)
    errors: Mapped[list] = mapped_column(JSON(), nullable=False, default=list)
    metadata_json: Mapped[dict] = mapped_column("metadata", JSON(), nullable=False, default=dict)

    samples: Mapped[list["TrafficSample"]] = relationship(  # type: ignore[name-defined]
        back_populates="collection_run"
    )


class AdapterStatus(Base):
    __tablename__ = "adapter_status"
    __table_args__ = (
        CheckConstraint("source IN ('snmp', 'ipfix')", name="source"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    adapter_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean(), nullable=False, default=False)
    configured: Mapped[bool] = mapped_column(Boolean(), nullable=False, default=False)
    healthy: Mapped[bool] = mapped_column(Boolean(), nullable=False, default=False)
    status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    capabilities: Mapped[dict] = mapped_column(JSON(), nullable=False, default=dict)
    config: Mapped[dict] = mapped_column(JSON(), nullable=False, default=dict)
    last_error: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

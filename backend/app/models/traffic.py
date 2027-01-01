"""Traffic samples (interface and device kept separate) and reconstructible daily usage."""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    Date,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import UTCDateTime

_SCOPE_ENTITY_DIRECTION = (
    "(measurement_scope = 'device' AND device_id IS NOT NULL AND interface_id IS NULL "
    "AND direction IN ('upload', 'download')) OR "
    "(measurement_scope = 'interface' AND interface_id IS NOT NULL AND device_id IS NULL "
    "AND direction IN ('in', 'out'))"
)


class TrafficSample(Base):
    __tablename__ = "traffic_samples"
    __table_args__ = (
        CheckConstraint("bytes >= 0", name="bytes_non_negative"),
        CheckConstraint("measurement_scope IN ('interface', 'device')", name="measurement_scope"),
        CheckConstraint("source IN ('snmp', 'ipfix')", name="source"),
        CheckConstraint("reliability IN ('exact', 'sampled', 'unknown')", name="reliability"),
        CheckConstraint("coverage IN ('complete', 'partial', 'unknown')", name="coverage"),
        CheckConstraint(_SCOPE_ENTITY_DIRECTION, name="scope_entity_direction"),
        Index("ix_traffic_samples_timestamp", "timestamp"),
        Index("ix_traffic_samples_device_timestamp", "device_id", "timestamp"),
        Index("ix_traffic_samples_interface_timestamp", "interface_id", "timestamp"),
        Index(
            "ix_traffic_samples_scope_source_reliability_timestamp",
            "measurement_scope",
            "source",
            "reliability",
            "timestamp",
        ),
        Index("ix_traffic_samples_collection_run", "collection_run_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    measurement_scope: Mapped[str] = mapped_column(String(16), nullable=False)
    device_id: Mapped[str | None] = mapped_column(
        String(80), ForeignKey("devices.device_id", ondelete="RESTRICT"), nullable=True
    )
    interface_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("interfaces.id", ondelete="RESTRICT"), nullable=True
    )
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    direction: Mapped[str] = mapped_column(String(16), nullable=False)
    bytes: Mapped[int] = mapped_column(BigInteger(), nullable=False)
    reliability: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str | None] = mapped_column(String(16), nullable=True)
    coverage: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    attribution_basis: Mapped[str | None] = mapped_column(String(32), nullable=True)
    adapter: Mapped[str | None] = mapped_column(String(128), nullable=True)
    metadata_json: Mapped[dict] = mapped_column("metadata", JSON(), nullable=False, default=dict)
    ingest_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    collection_run_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("collection_runs.id", ondelete="SET NULL"), nullable=True
    )

    device: Mapped["Device | None"] = relationship()  # type: ignore[name-defined]
    interface: Mapped["Interface | None"] = relationship()  # type: ignore[name-defined]
    collection_run: Mapped["CollectionRun | None"] = relationship(back_populates="samples")


class DailyUsage(Base):
    __tablename__ = "daily_usage"
    __table_args__ = (
        UniqueConstraint(
            "date",
            "measurement_scope",
            "scope_key",
            "direction",
            "source",
            "reliability",
            name="uq_daily_usage_key",
        ),
        CheckConstraint("total_bytes >= 0", name="total_bytes_non_negative"),
        CheckConstraint("measurement_scope IN ('interface', 'device')", name="measurement_scope"),
        CheckConstraint("source IN ('snmp', 'ipfix')", name="source"),
        CheckConstraint("reliability IN ('exact', 'sampled', 'unknown')", name="reliability"),
        CheckConstraint(_SCOPE_ENTITY_DIRECTION, name="scope_entity_direction"),
        Index("ix_daily_usage_date", "date"),
        Index("ix_daily_usage_device_date", "device_id", "date"),
        Index("ix_daily_usage_interface_date", "interface_id", "date"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    date: Mapped[date] = mapped_column(Date(), nullable=False)
    measurement_scope: Mapped[str] = mapped_column(String(16), nullable=False)
    device_id: Mapped[str | None] = mapped_column(
        String(80), ForeignKey("devices.device_id", ondelete="RESTRICT"), nullable=True
    )
    interface_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("interfaces.id", ondelete="RESTRICT"), nullable=True
    )
    scope_key: Mapped[str] = mapped_column(String(128), nullable=False)
    direction: Mapped[str] = mapped_column(String(16), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    reliability: Mapped[str] = mapped_column(String(16), nullable=False)
    total_bytes: Mapped[int] = mapped_column(BigInteger(), nullable=False, default=0)

"""Device and IP ownership-period history models."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, CheckConstraint, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import UTCDateTime


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(
            "identity_confidence IS NULL OR identity_confidence IN ('high', 'medium', 'low')",
            name="identity_confidence",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    mac_address: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    identity_confidence: Mapped[str | None] = mapped_column(String(16), nullable=True)
    mac_locally_administered: Mapped[bool] = mapped_column(Boolean(), nullable=False, default=False)
    metadata_json: Mapped[dict] = mapped_column("metadata", JSON(), nullable=False, default=dict)

    ip_history: Mapped[list["DeviceIpHistory"]] = relationship(
        back_populates="device",
        order_by="DeviceIpHistory.first_seen",
    )


class DeviceIpHistory(Base):
    """One observation period of an IP being held by a device.

    There is deliberately NO unique constraint on (device_id, ip_address, source): the
    same device receiving the same IP again creates a new period. A period is active while
    ``ended_at`` is NULL; it is closed when an unambiguous snapshot shows another owner.
    Ambiguous snapshots never close or create periods (conservative history).
    """

    __tablename__ = "device_ip_history"
    __table_args__ = (
        Index("ix_device_ip_history_ip_address", "ip_address"),
        Index("ix_device_ip_history_ip_last_seen", "ip_address", "last_seen"),
        Index("ix_device_ip_history_device_ip_first_seen", "device_id", "ip_address", "first_seen"),
        Index("ix_device_ip_history_active", "ip_address", "ended_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("devices.device_id", ondelete="RESTRICT"),
        nullable=False,
    )
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[str | None] = mapped_column(String(16), nullable=True)

    device: Mapped[Device] = relationship(back_populates="ip_history")

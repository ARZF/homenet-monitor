"""Device and IP-history repository."""

from __future__ import annotations

from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session

from app.core.devices import normalize_mac
from app.models import Device, DeviceIpHistory


def _like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class DeviceRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, device_id: str) -> Device | None:
        return self._session.scalar(select(Device).where(Device.device_id == device_id))

    def get_by_mac(self, mac_address: str) -> Device | None:
        normalized = normalize_mac(mac_address) or mac_address.strip().lower()
        return self._session.scalar(select(Device).where(Device.mac_address == normalized))

    def add(self, device: Device) -> Device:
        self._session.add(device)
        return device

    def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        ip_address: str | None = None,
        mac_address: str | None = None,
        hostname: str | None = None,
    ) -> tuple[list[Device], int]:
        conditions = []
        if ip_address is not None:
            conditions.append(
                exists().where(
                    DeviceIpHistory.device_id == Device.device_id,
                    DeviceIpHistory.ip_address == ip_address.strip(),
                )
            )
        if mac_address is not None:
            normalized = normalize_mac(mac_address) or mac_address.strip().lower()
            conditions.append(Device.mac_address == normalized)
        if hostname is not None:
            conditions.append(
                func.lower(Device.hostname).like(_like_pattern(hostname.lower()), escape="\\")
            )
        count = self._session.scalar(
            select(func.count()).select_from(Device).where(*conditions)
        )
        rows = list(
            self._session.scalars(
                select(Device)
                .where(*conditions)
                .order_by(Device.id.asc())
                .limit(limit)
                .offset(offset)
            )
        )
        return rows, int(count or 0)

    def ip_history(self, device_id: str) -> list[DeviceIpHistory]:
        return list(
            self._session.scalars(
                select(DeviceIpHistory)
                .where(DeviceIpHistory.device_id == device_id)
                .order_by(DeviceIpHistory.first_seen.asc(), DeviceIpHistory.id.asc())
            )
        )

    def active_ip_addresses(self, device_id: str) -> list[str]:
        return list(
            self._session.scalars(
                select(DeviceIpHistory.ip_address)
                .where(DeviceIpHistory.device_id == device_id, DeviceIpHistory.ended_at.is_(None))
                .order_by(DeviceIpHistory.ip_address.asc())
                .distinct()
            )
        )

    def active_periods_for_ip(self, ip_address: str) -> list[DeviceIpHistory]:
        return list(
            self._session.scalars(
                select(DeviceIpHistory)
                .where(
                    DeviceIpHistory.ip_address == ip_address,
                    DeviceIpHistory.ended_at.is_(None),
                )
                .order_by(DeviceIpHistory.first_seen.asc(), DeviceIpHistory.id.asc())
            )
        )

    def active_periods_for_device(self, device_id: str) -> list[DeviceIpHistory]:
        return list(
            self._session.scalars(
                select(DeviceIpHistory)
                .where(
                    DeviceIpHistory.device_id == device_id,
                    DeviceIpHistory.ended_at.is_(None),
                )
                .order_by(DeviceIpHistory.first_seen.asc(), DeviceIpHistory.id.asc())
            )
        )

    def add_ip_period(self, period: DeviceIpHistory) -> DeviceIpHistory:
        self._session.add(period)
        return period

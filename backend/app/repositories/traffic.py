"""Traffic sample and daily-usage repository."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models import DailyUsage, TrafficSample


def _start_of_day_utc(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=timezone.utc)


class TrafficRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def existing_ingest_keys(self, keys: list[str]) -> set[str]:
        if not keys:
            return set()
        rows = self._session.scalars(
            select(TrafficSample.ingest_key).where(TrafficSample.ingest_key.in_(keys))
        )
        return set(rows)

    def insert_ignore_conflict(self, values: dict) -> bool:
        """INSERT ... ON CONFLICT(ingest_key) DO NOTHING. Returns True when a row was inserted."""
        statement = (
            sqlite_insert(TrafficSample.__table__)
            .values(**values)
            .on_conflict_do_nothing(index_elements=["ingest_key"])
        )
        result = self._session.execute(statement)
        return bool(result.rowcount and result.rowcount > 0)

    def list_samples(
        self,
        *,
        from_: datetime | None = None,
        to: datetime | None = None,
        device_id: str | None = None,
        interface_id: int | None = None,
        measurement_scope: str | None = None,
        source: str | None = None,
        direction: str | None = None,
        reliability: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[TrafficSample], int]:
        conditions = self._conditions(
            from_=from_,
            to=to,
            device_id=device_id,
            interface_id=interface_id,
            measurement_scope=measurement_scope,
            source=source,
            direction=direction,
            reliability=reliability,
        )
        total = self._session.scalar(
            select(func.count()).select_from(TrafficSample).where(*conditions)
        )
        rows = list(
            self._session.scalars(
                select(TrafficSample)
                .where(*conditions)
                .order_by(TrafficSample.timestamp.asc(), TrafficSample.id.asc())
                .limit(limit)
                .offset(offset)
            )
        )
        return rows, int(total or 0)

    def aggregate_hourly(
        self,
        *,
        from_: datetime,
        to: datetime,
        device_id: str | None = None,
        interface_id: int | None = None,
        measurement_scope: str | None = None,
        source: str | None = None,
        direction: str | None = None,
        reliability: str | None = None,
    ) -> list[dict]:
        conditions = self._conditions(
            from_=from_,
            to=to,
            device_id=device_id,
            interface_id=interface_id,
            measurement_scope=measurement_scope,
            source=source,
            direction=direction,
            reliability=reliability,
        )
        bucket = func.strftime("%Y-%m-%d %H:00:00", TrafficSample.timestamp).label("bucket")
        rows = self._session.execute(
            select(
                bucket,
                TrafficSample.measurement_scope,
                TrafficSample.device_id,
                TrafficSample.interface_id,
                TrafficSample.direction,
                TrafficSample.source,
                TrafficSample.reliability,
                func.coalesce(func.sum(TrafficSample.bytes), 0).label("total_bytes"),
            )
            .where(*conditions)
            .group_by(
                bucket,
                TrafficSample.measurement_scope,
                TrafficSample.device_id,
                TrafficSample.interface_id,
                TrafficSample.direction,
                TrafficSample.source,
                TrafficSample.reliability,
            )
            .order_by(bucket.asc())
        )
        return [
            {
                "bucket": row.bucket,
                "measurement_scope": row.measurement_scope,
                "device_id": row.device_id,
                "interface_id": row.interface_id,
                "direction": row.direction,
                "source": row.source,
                "reliability": row.reliability,
                "total_bytes": int(row.total_bytes),
            }
            for row in rows
        ]

    def aggregate_daily(
        self,
        *,
        from_: datetime,
        to: datetime,
        device_id: str | None = None,
        interface_id: int | None = None,
        measurement_scope: str | None = None,
        source: str | None = None,
        direction: str | None = None,
        reliability: str | None = None,
    ) -> list[dict]:
        conditions = self._conditions(
            from_=from_,
            to=to,
            device_id=device_id,
            interface_id=interface_id,
            measurement_scope=measurement_scope,
            source=source,
            direction=direction,
            reliability=reliability,
        )
        bucket = func.date(TrafficSample.timestamp).label("bucket")
        rows = self._session.execute(
            select(
                bucket,
                TrafficSample.measurement_scope,
                TrafficSample.device_id,
                TrafficSample.interface_id,
                TrafficSample.direction,
                TrafficSample.source,
                TrafficSample.reliability,
                func.coalesce(func.sum(TrafficSample.bytes), 0).label("total_bytes"),
            )
            .where(*conditions)
            .group_by(
                bucket,
                TrafficSample.measurement_scope,
                TrafficSample.device_id,
                TrafficSample.interface_id,
                TrafficSample.direction,
                TrafficSample.source,
                TrafficSample.reliability,
            )
            .order_by(bucket.asc())
        )
        return [
            {
                "bucket": row.bucket,
                "measurement_scope": row.measurement_scope,
                "device_id": row.device_id,
                "interface_id": row.interface_id,
                "direction": row.direction,
                "source": row.source,
                "reliability": row.reliability,
                "total_bytes": int(row.total_bytes),
            }
            for row in rows
        ]

    @staticmethod
    def _conditions(
        *,
        from_: datetime | None,
        to: datetime | None,
        device_id: str | None,
        interface_id: int | None,
        measurement_scope: str | None,
        source: str | None,
        direction: str | None,
        reliability: str | None,
    ) -> list:
        conditions = []
        if from_ is not None:
            conditions.append(TrafficSample.timestamp >= from_)
        if to is not None:
            conditions.append(TrafficSample.timestamp <= to)
        if device_id is not None:
            conditions.append(TrafficSample.device_id == device_id)
        if interface_id is not None:
            conditions.append(TrafficSample.interface_id == interface_id)
        if measurement_scope is not None:
            conditions.append(TrafficSample.measurement_scope == measurement_scope)
        if source is not None:
            conditions.append(TrafficSample.source == source)
        if direction is not None:
            conditions.append(TrafficSample.direction == direction)
        if reliability is not None:
            conditions.append(TrafficSample.reliability == reliability)
        return conditions


class DailyUsageRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def delete_dates(self, dates: list[date]) -> None:
        if not dates:
            return
        self._session.execute(delete(DailyUsage).where(DailyUsage.date.in_(dates)))

    def add(self, row: DailyUsage) -> DailyUsage:
        self._session.add(row)
        return row

    def daily_rows_for_date(self, day: date) -> list[DailyUsage]:
        return list(
            self._session.scalars(
                select(DailyUsage)
                .where(DailyUsage.date == day)
                .order_by(DailyUsage.measurement_scope.asc(), DailyUsage.scope_key.asc())
            )
        )

    def aggregate_samples_for_day(self, day: date) -> list[dict]:
        start = _start_of_day_utc(day)
        end = start + timedelta(days=1)
        rows = self._session.execute(
            select(
                TrafficSample.measurement_scope,
                TrafficSample.device_id,
                TrafficSample.interface_id,
                TrafficSample.direction,
                TrafficSample.source,
                TrafficSample.reliability,
                func.coalesce(func.sum(TrafficSample.bytes), 0).label("total_bytes"),
            )
            .where(TrafficSample.timestamp >= start, TrafficSample.timestamp < end)
            .group_by(
                TrafficSample.measurement_scope,
                TrafficSample.device_id,
                TrafficSample.interface_id,
                TrafficSample.direction,
                TrafficSample.source,
                TrafficSample.reliability,
            )
            .order_by(
                TrafficSample.measurement_scope.asc(),
                TrafficSample.device_id.asc(),
                TrafficSample.interface_id.asc(),
            )
        )
        aggregates: list[dict] = []
        for row in rows:
            if row.measurement_scope == "device":
                scope_key = f"device:{row.device_id}"
            else:
                scope_key = f"interface:{row.interface_id}"
            aggregates.append(
                {
                    "date": day,
                    "measurement_scope": row.measurement_scope,
                    "device_id": row.device_id,
                    "interface_id": row.interface_id,
                    "scope_key": scope_key,
                    "direction": row.direction,
                    "source": row.source,
                    "reliability": row.reliability,
                    "total_bytes": int(row.total_bytes),
                }
            )
        return aggregates

    def rebuild_for_dates(self, dates: set[date]) -> list[date]:
        ordered = sorted(dates)
        if not ordered:
            return []
        self.delete_dates(ordered)
        for day in ordered:
            for aggregate in self.aggregate_samples_for_day(day):
                self.add(DailyUsage(**aggregate))
        return ordered

    def list_daily(
        self,
        *,
        date_from: date | None = None,
        date_to: date | None = None,
        device_id: str | None = None,
        interface_id: int | None = None,
        measurement_scope: str | None = None,
        source: str | None = None,
        direction: str | None = None,
        reliability: str | None = None,
    ) -> list[DailyUsage]:
        conditions = []
        if date_from is not None:
            conditions.append(DailyUsage.date >= date_from)
        if date_to is not None:
            conditions.append(DailyUsage.date <= date_to)
        if device_id is not None:
            conditions.append(DailyUsage.device_id == device_id)
        if interface_id is not None:
            conditions.append(DailyUsage.interface_id == interface_id)
        if measurement_scope is not None:
            conditions.append(DailyUsage.measurement_scope == measurement_scope)
        if source is not None:
            conditions.append(DailyUsage.source == source)
        if direction is not None:
            conditions.append(DailyUsage.direction == direction)
        if reliability is not None:
            conditions.append(DailyUsage.reliability == reliability)
        return list(
            self._session.scalars(
                select(DailyUsage)
                .where(*conditions)
                .order_by(
                    DailyUsage.date.asc(),
                    DailyUsage.measurement_scope.asc(),
                    DailyUsage.scope_key.asc(),
                    DailyUsage.direction.asc(),
                    DailyUsage.source.asc(),
                    DailyUsage.reliability.asc(),
                )
            )
        )

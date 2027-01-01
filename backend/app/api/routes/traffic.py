"""GET /api/v1/traffic/history and /api/v1/traffic/summary"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.dependencies import get_clock, get_session
from app.schemas.api import (
    DirectionValue,
    IntervalValue,
    MeasurementScopeValue,
    Page,
    ReliabilityValue,
    SourceValue,
    TrafficSampleRead,
    TrafficSummaryResponse,
)
from app.services.api_queries import TrafficQueryService, normalize_time_range

router = APIRouter(prefix="/traffic", tags=["traffic"])


def _validated_range(
    from_: datetime | None, to: datetime | None, clock: Callable[[], datetime]
) -> tuple[datetime, datetime]:
    try:
        return normalize_time_range(from_, to, now=clock())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/history", response_model=Page[TrafficSampleRead])
def traffic_history(
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = None,
    device_id: str | None = None,
    interface_id: int | None = None,
    measurement_scope: MeasurementScopeValue | None = None,
    source: SourceValue | None = None,
    direction: DirectionValue | None = None,
    reliability: ReliabilityValue | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    clock: Callable[[], datetime] = Depends(get_clock),
) -> Page[TrafficSampleRead]:
    start, end = _validated_range(from_, to, clock)
    items, total = TrafficQueryService(session).history(
        from_=start,
        to=end,
        device_id=device_id,
        interface_id=interface_id,
        measurement_scope=measurement_scope,
        source=source,
        direction=direction,
        reliability=reliability,
        limit=limit,
        offset=offset,
    )
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/summary", response_model=TrafficSummaryResponse)
def traffic_summary(
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = None,
    interval: IntervalValue = Query(default="day"),
    device_id: str | None = None,
    interface_id: int | None = None,
    measurement_scope: MeasurementScopeValue | None = None,
    source: SourceValue | None = None,
    direction: DirectionValue | None = None,
    reliability: ReliabilityValue | None = None,
    session: Session = Depends(get_session),
    clock: Callable[[], datetime] = Depends(get_clock),
) -> TrafficSummaryResponse:
    start, end = _validated_range(from_, to, clock)
    buckets = TrafficQueryService(session).summary(
        from_=start,
        to=end,
        interval=interval,
        device_id=device_id,
        interface_id=interface_id,
        measurement_scope=measurement_scope,
        source=source,
        direction=direction,
        reliability=reliability,
    )
    return TrafficSummaryResponse(from_=start, to=end, interval=interval, buckets=buckets)

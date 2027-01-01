"""FastAPI dependencies: DB sessions, clock and query services."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import datetime, timezone

from fastapi import Depends, Request
from sqlalchemy.orm import Session, sessionmaker

from app.services.api_queries import AdapterQueryService, TrafficQueryService


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def get_session_factory(request: Request) -> sessionmaker[Session]:
    return request.app.state.session_factory


def get_session(request: Request) -> Iterator[Session]:
    factory = get_session_factory(request)
    with factory() as session:
        try:
            yield session
        except Exception:
            session.rollback()
            raise


def get_clock(request: Request) -> Callable[[], datetime]:
    return getattr(request.app.state, "clock", _utc_now) or _utc_now


def get_traffic_service(session: Session = Depends(get_session)) -> TrafficQueryService:
    return TrafficQueryService(session)


def get_adapter_service(session: Session = Depends(get_session)) -> AdapterQueryService:
    return AdapterQueryService(session)

"""GET /api/v1/status"""

from __future__ import annotations

from fastapi import APIRouter, Request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.repositories import AdapterStatusRepository, CollectionRunRepository
from app.schemas.api import DatabaseStatus, PollingStatus, StatusResponse
from app.services.api_queries import adapter_read, polling_settings_defaults, run_read

router = APIRouter(tags=["status"])


@router.get("/status", response_model=StatusResponse)
def get_status(request: Request) -> StatusResponse:
    factory = request.app.state.session_factory
    database_path = getattr(request.app.state, "database_path", "unknown")
    database = DatabaseStatus(status="ok", path=database_path)
    last_run = None
    adapters = []
    try:
        with factory() as session:
            session.execute(text("SELECT 1"))
            latest = CollectionRunRepository(session).latest()
            last_run = run_read(latest) if latest is not None else None
            adapters = [adapter_read(row) for row in AdapterStatusRepository(session).list()]
    except SQLAlchemyError as exc:
        database = DatabaseStatus(
            status="error",
            path=database_path,
            detail=f"database unavailable ({type(exc).__name__})",
        )

    state = getattr(request.app.state, "polling_state", None) or {}
    defaults = polling_settings_defaults(getattr(request.app.state, "api_settings", None))
    polling = PollingStatus(
        enabled=bool(state.get("enabled", defaults["enabled"])),
        running=bool(state.get("running", defaults["running"])),
        interval_seconds=float(state.get("interval_seconds", defaults["interval_seconds"])),
        last_attempt_at=state.get("last_attempt_at"),
        last_success_at=state.get("last_success_at"),
        last_error=state.get("last_error"),
    )
    last_persistence_error = getattr(request.app.state, "last_persistence_error", None)
    degraded = (
        database.status != "ok"
        or last_persistence_error is not None
        or (polling.enabled and polling.last_error is not None)
    )
    return StatusResponse(
        status="degraded" if degraded else "ok",
        database=database,
        polling=polling,
        last_collection_run=last_run,
        adapters=adapters,
        last_persistence_error=last_persistence_error,
    )

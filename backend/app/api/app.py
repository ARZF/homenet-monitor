"""FastAPI application factory for HomeNet Monitor (base path /api/v1).

Importing this module must not open sockets or database connections. The lifespan
creates the engine/session factory (unless injected for tests), starts the single
Collector + IPFIX receiver only when polling is enabled, runs the polling task, and
releases the task, receiver and engine on shutdown. Alembic migrations are explicit and
are never run by the API startup.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.api.routes import adapters, devices, interfaces, status, traffic
from app.core.config import (
    ApiSettings,
    load_api_settings,
    load_database_settings,
    load_inventory_settings,
)
from app.db import create_db_engine, create_session_factory, describe_database, resolve_database_url
from app.schemas.devices import DeviceInventoryResult
from app.services.api_queries import polling_settings_defaults
from app.services.collector import Collector, validate_poll_interval
from app.services.inventory_snapshot import InventorySnapshotService
from app.services.persistence import PersistenceService

API_PREFIX = "/api/v1"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _safe_error(exc: Exception) -> str:
    text = str(exc).strip()
    return f"{type(exc).__name__}: {text[:300]}" if text else type(exc).__name__


def _default_inventory_refresh_seconds() -> float:
    """Inventory snapshot refresh interval, independent of IPFIX being enabled."""
    try:
        return load_inventory_settings().refresh_seconds
    except Exception as exc:
        raise ValueError(
            "invalid HOMENET_INVENTORY_REFRESH_SECONDS: must be a positive number of seconds"
        ) from exc


async def _sqlalchemy_error_handler(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
    # Never expose SQL, connection strings or secrets in error responses.
    return JSONResponse(status_code=503, content={"detail": "database unavailable"})


async def _polling_loop(
    *,
    app: FastAPI,
    collector: Any,
    persistence: PersistenceService,
    snapshot_service: InventorySnapshotService,
    clock: Callable[[], datetime],
    interval: float,
) -> None:
    state = app.state.polling_state
    state["running"] = True
    try:
        while True:
            started_at = clock()
            state["last_attempt_at"] = started_at
            # Inventory refresh is independent of IPFIX: the shared snapshot is refreshed
            # on its own interval before collection, so Collector (IPFIX attribution) and
            # persistence use the same snapshot and only one refresh happens per cycle.
            try:
                await snapshot_service.get_inventory_result(now=started_at)
            except Exception:
                pass  # recorded in snapshot_service.last_error and reported below
            try:
                result = await collector.collect()
            except Exception as exc:
                state["last_error"] = f"collection failed: {_safe_error(exc)}"
            else:
                try:
                    finished_at = clock()
                    # The shared snapshot was already refreshed for this cycle.
                    snapshot = await snapshot_service.snapshot_for(
                        result, now=finished_at, refresh=False
                    )
                    await asyncio.to_thread(
                        persistence.save_collector_result,
                        result,
                        snapshot,
                        started_at=started_at,
                        finished_at=finished_at,
                        trigger="api_poll",
                    )
                    state["last_success_at"] = finished_at
                    state["last_error"] = snapshot_service.last_error
                    app.state.last_persistence_error = None
                except Exception as exc:
                    message = _safe_error(exc)
                    state["last_error"] = (
                        snapshot_service.last_error or f"persistence failed: {message}"
                    )
                    app.state.last_persistence_error = f"persistence failed: {message}"
            await asyncio.sleep(interval)
    except asyncio.CancelledError:
        raise
    finally:
        state["running"] = False


def create_app(
    *,
    database_url: str | None = None,
    engine: Engine | None = None,
    session_factory: sessionmaker[Session] | None = None,
    clock: Callable[[], datetime] | None = None,
    api_settings: ApiSettings | None = None,
    poll_enabled: bool | None = None,
    poll_interval_seconds: float | None = None,
    collector_factory: Callable[[], Any] | None = None,
    persistence_service: PersistenceService | None = None,
    inventory_provider: Callable[[], Awaitable[DeviceInventoryResult]] | None = None,
    inventory_refresh_seconds: float | None = None,
) -> FastAPI:
    settings = api_settings or load_api_settings()
    effective_poll_enabled = settings.poll_enabled if poll_enabled is None else poll_enabled
    effective_interval = (
        settings.poll_interval_seconds
        if poll_interval_seconds is None
        else validate_poll_interval(poll_interval_seconds)
    )
    effective_inventory_refresh = (
        _default_inventory_refresh_seconds()
        if inventory_refresh_seconds is None
        else float(inventory_refresh_seconds)
    )
    if effective_inventory_refresh <= 0:
        raise ValueError("inventory_refresh_seconds must be positive")
    effective_clock = clock or _utc_now
    effective_url = resolve_database_url(database_url or load_database_settings().db_url)
    database_path = (
        describe_database(str(engine.url)) if engine is not None else describe_database(effective_url)
    )

    async def shutdown_cleanup() -> None:
        task = app.state.poll_task
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
            app.state.poll_task = None
        collector = app.state.collector
        if collector is not None:
            stop = getattr(collector, "stop", None)
            if stop is not None:
                try:
                    await stop()
                except Exception:
                    pass
            app.state.collector = None
        app.state.polling_state["running"] = False

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        owned_engine: Engine | None = None
        if session_factory is not None:
            active_engine = engine
            active_factory = session_factory
        elif engine is not None:
            active_engine = engine
            active_factory = create_session_factory(engine)
        else:
            owned_engine = create_db_engine(effective_url)
            active_engine = owned_engine
            active_factory = create_session_factory(owned_engine)
        app.state.engine = active_engine
        app.state.session_factory = active_factory
        app.state.api_settings = settings
        app.state.clock = effective_clock
        app.state.database_path = database_path
        app.state.poll_enabled = effective_poll_enabled
        app.state.poll_interval_seconds = effective_interval
        app.state.collector_factory = collector_factory
        app.state.collector = None
        app.state.poll_task = None
        app.state.persistence_service = persistence_service or PersistenceService(active_factory)
        app.state.inventory_snapshot_service = None
        app.state.polling_state = {
            **polling_settings_defaults(settings),
            "enabled": effective_poll_enabled,
            "interval_seconds": effective_interval,
        }
        app.state.last_persistence_error = None

        if effective_poll_enabled:
            snapshot_service = InventorySnapshotService(
                provider=inventory_provider,
                refresh_interval_seconds=effective_inventory_refresh,
                clock=effective_clock,
            )
            app.state.inventory_snapshot_service = snapshot_service
            if collector_factory is not None:
                collector = collector_factory()
            else:
                collector = Collector(
                    clock=effective_clock,
                    inventory_provider=snapshot_service.provider_for_collector,
                    inventory_refresh_seconds=effective_inventory_refresh,
                )
            app.state.collector = collector
            try:
                await collector.start()
            except Exception as exc:
                # IPFIX/collector startup failure must not take the API down.
                app.state.polling_state["last_error"] = f"collector start failed: {_safe_error(exc)}"
            app.state.poll_task = asyncio.create_task(
                _polling_loop(
                    app=app,
                    collector=collector,
                    persistence=app.state.persistence_service,
                    snapshot_service=snapshot_service,
                    clock=effective_clock,
                    interval=effective_interval,
                )
            )
        try:
            yield
        finally:
            await app.state.shutdown_cleanup()
            if owned_engine is not None:
                owned_engine.dispose()

    app = FastAPI(title="HomeNet Monitor API", version="0.1.0", lifespan=lifespan)
    app.state.shutdown_cleanup = shutdown_cleanup
    app.state.polling_state = {
        **polling_settings_defaults(settings),
        "enabled": effective_poll_enabled,
        "interval_seconds": effective_interval,
    }
    app.state.database_path = database_path
    app.state.api_settings = settings
    app.state.last_persistence_error = None
    app.state.collector = None
    app.state.poll_task = None
    app.state.persistence_service = None
    app.state.inventory_snapshot_service = None
    app.add_exception_handler(SQLAlchemyError, _sqlalchemy_error_handler)
    app.include_router(status.router, prefix=API_PREFIX)
    app.include_router(devices.router, prefix=API_PREFIX)
    app.include_router(interfaces.router, prefix=API_PREFIX)
    app.include_router(traffic.router, prefix=API_PREFIX)
    app.include_router(adapters.router, prefix=API_PREFIX)
    return app


app = create_app()

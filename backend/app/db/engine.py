"""SQLite engine creation, path resolution and PRAGMA configuration.

The default database path is resolved relative to ``backend/`` (never the current
working directory). Relative SQLite URLs are resolved the same way. WAL, busy_timeout,
foreign_keys=ON and synchronous=NORMAL are applied on every SQLite connection.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, make_url
from sqlalchemy.engine import URL
from sqlalchemy.pool import StaticPool

from app.core.config import BACKEND_DIR, DEFAULT_DB_PATH

DEFAULT_DATABASE_URL = f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"


def resolve_database_url(url: str | None = None) -> str:
    """Return a URL with SQLite file paths resolved independently of the CWD."""
    raw = (url or DEFAULT_DATABASE_URL).strip()
    parsed = make_url(raw)
    if parsed.get_backend_name() != "sqlite" or not parsed.database:
        return raw
    database = parsed.database
    if database == ":memory:":
        return raw
    path = Path(database)
    if not path.is_absolute():
        path = (BACKEND_DIR / path).resolve()
    else:
        path = path.resolve()
    return parsed.set(database=str(path)).render_as_string(hide_password=False)


def describe_database(url: str | None = None) -> str:
    """Safe database location for status output (no URL credentials)."""
    parsed = make_url(resolve_database_url(url))
    if parsed.get_backend_name() == "sqlite":
        return parsed.database or ":memory:"
    return f"{parsed.get_backend_name()}://{parsed.host or ''}/{parsed.database or ''}".rstrip("/")


def _configure_sqlite_connection(dbapi_connection: Any, _connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA synchronous=NORMAL")
    finally:
        cursor.close()


def create_db_engine(url: str | None = None, *, echo: bool = False) -> Engine:
    """Create a configured engine. Does not connect or open a file until first use."""
    resolved = resolve_database_url(url)
    parsed = make_url(resolved)
    kwargs: dict[str, Any] = {"echo": echo, "future": True}
    if parsed.get_backend_name() == "sqlite":
        database = parsed.database
        if database and database != ":memory:":
            Path(database).parent.mkdir(parents=True, exist_ok=True)
        else:
            kwargs["poolclass"] = StaticPool
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        engine = create_engine(resolved, **kwargs)
        event.listen(engine, "connect", _configure_sqlite_connection)
        return engine
    return create_engine(resolved, **kwargs)

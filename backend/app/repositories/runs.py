"""Collection-run and adapter-status repository."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AdapterStatus, CollectionRun


class CollectionRunRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get_by_run_key(self, run_key: str) -> CollectionRun | None:
        return self._session.scalar(select(CollectionRun).where(CollectionRun.run_key == run_key))

    def get(self, run_id: int) -> CollectionRun | None:
        return self._session.get(CollectionRun, run_id)

    def add(self, run: CollectionRun) -> CollectionRun:
        self._session.add(run)
        return run

    def latest(self) -> CollectionRun | None:
        return self._session.scalar(
            select(CollectionRun).order_by(CollectionRun.started_at.desc(), CollectionRun.id.desc()).limit(1)
        )

    def recent(self, limit: int = 20) -> list[CollectionRun]:
        return list(
            self._session.scalars(
                select(CollectionRun).order_by(CollectionRun.started_at.desc(), CollectionRun.id.desc()).limit(limit)
            )
        )


class AdapterStatusRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, adapter_name: str) -> AdapterStatus | None:
        return self._session.scalar(
            select(AdapterStatus).where(AdapterStatus.adapter_name == adapter_name)
        )

    def list(self) -> list[AdapterStatus]:
        return list(self._session.scalars(select(AdapterStatus).order_by(AdapterStatus.adapter_name.asc())))

    def upsert(
        self,
        *,
        adapter_name: str,
        source: str,
        enabled: bool,
        configured: bool,
        healthy: bool,
        status: str | None,
        capabilities: dict,
        config: dict,
        last_error: str | None,
        last_checked_at,
        last_success_at,
    ) -> AdapterStatus:
        row = self.get(adapter_name)
        if row is None:
            row = AdapterStatus(adapter_name=adapter_name, source=source)
            self._session.add(row)
        row.source = source
        row.enabled = enabled
        row.configured = configured
        row.healthy = healthy
        row.status = status
        row.capabilities = capabilities
        row.config = config
        row.last_error = last_error
        row.last_checked_at = last_checked_at
        row.last_success_at = last_success_at
        return row

"""Interface repository."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Interface


class InterfaceRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, interface_id: int) -> Interface | None:
        return self._session.get(Interface, interface_id)

    def get_by_agent_index(self, agent_key: str, interface_index: int) -> Interface | None:
        return self._session.scalar(
            select(Interface).where(
                Interface.agent_key == agent_key,
                Interface.interface_index == interface_index,
            )
        )

    def add(self, interface: Interface) -> Interface:
        self._session.add(interface)
        return interface

    def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        agent_key: str | None = None,
        interface_index: int | None = None,
    ) -> tuple[list[Interface], int]:
        conditions = []
        if agent_key is not None:
            conditions.append(Interface.agent_key == agent_key)
        if interface_index is not None:
            conditions.append(Interface.interface_index == interface_index)
        count = self._session.scalar(
            select(func.count()).select_from(Interface).where(*conditions)
        )
        rows = list(
            self._session.scalars(
                select(Interface)
                .where(*conditions)
                .order_by(Interface.agent_key.asc(), Interface.interface_index.asc(), Interface.id.asc())
                .limit(limit)
                .offset(offset)
            )
        )
        return rows, int(count or 0)

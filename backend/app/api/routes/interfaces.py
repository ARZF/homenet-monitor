"""GET /api/v1/interfaces and /api/v1/interfaces/{interface_id}"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.dependencies import get_session
from app.repositories import InterfaceRepository
from app.schemas.api import InterfaceRead, Page
from app.services.api_queries import interface_read

router = APIRouter(prefix="/interfaces", tags=["interfaces"])


@router.get("", response_model=Page[InterfaceRead])
def list_interfaces(
    agent_key: str | None = None,
    interface_index: int | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> Page[InterfaceRead]:
    rows, total = InterfaceRepository(session).list(
        limit=limit, offset=offset, agent_key=agent_key, interface_index=interface_index
    )
    return Page(items=[interface_read(row) for row in rows], total=total, limit=limit, offset=offset)


@router.get("/{interface_id}", response_model=InterfaceRead)
def get_interface(interface_id: int, session: Session = Depends(get_session)) -> InterfaceRead:
    row = InterfaceRepository(session).get(interface_id)
    if row is None:
        raise HTTPException(status_code=404, detail="interface not found")
    return interface_read(row)

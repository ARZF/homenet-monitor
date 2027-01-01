"""GET /api/v1/devices and /api/v1/devices/{device_id}"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.dependencies import get_session
from app.repositories import DeviceRepository
from app.schemas.api import DeviceDetail, DeviceRead, Page
from app.services.api_queries import device_detail, device_read

router = APIRouter(prefix="/devices", tags=["devices"])


@router.get("", response_model=Page[DeviceRead])
def list_devices(
    ip_address: str | None = None,
    mac_address: str | None = None,
    hostname: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
) -> Page[DeviceRead]:
    repository = DeviceRepository(session)
    rows, total = repository.list(
        limit=limit, offset=offset, ip_address=ip_address, mac_address=mac_address, hostname=hostname
    )
    items = [
        device_read(row, repository.active_ip_addresses(row.device_id)) for row in rows
    ]
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/{device_id}", response_model=DeviceDetail)
def get_device(device_id: str, session: Session = Depends(get_session)) -> DeviceDetail:
    repository = DeviceRepository(session)
    row = repository.get(device_id)
    if row is None:
        raise HTTPException(status_code=404, detail="device not found")
    return device_detail(row, repository.ip_history(device_id))

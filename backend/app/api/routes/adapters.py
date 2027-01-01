"""GET /api/v1/adapters and /api/v1/adapters/ipfix/status"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.api.dependencies import get_adapter_service, get_clock
from app.schemas.api import AdapterStatusRead, IpfixAdapterStatusResponse
from app.services.api_queries import AdapterQueryService
from app.services.collector import ipfix_runtime_snapshot

router = APIRouter(prefix="/adapters", tags=["adapters"])


@router.get("", response_model=list[AdapterStatusRead])
def list_adapters(
    service: AdapterQueryService = Depends(get_adapter_service),
) -> list[AdapterStatusRead]:
    return service.list_adapters()


@router.get("/ipfix/status", response_model=IpfixAdapterStatusResponse)
async def ipfix_status(
    request: Request,
    service: AdapterQueryService = Depends(get_adapter_service),
    clock=Depends(get_clock),
) -> IpfixAdapterStatusResponse:
    """Live IPFIX status from the current configuration and the running receiver.

    Never starts the receiver: with polling disabled the state is ``disabled`` or
    ``configured_not_started``. Persisted rows are returned only as ``last_persisted``.
    """
    collector = getattr(request.app.state, "collector", None)
    probe = getattr(collector, "ipfix_runtime_status", None)
    if callable(probe):
        runtime = await probe()
    else:
        runtime = await ipfix_runtime_snapshot()
    snapshot_service = getattr(request.app.state, "inventory_snapshot_service", None)
    inventory = (
        snapshot_service.inventory_summary(now=clock())
        if snapshot_service is not None
        else None
    )
    # Reads the persisted history from the DB; DB errors surface as 503.
    return service.ipfix_status(runtime, inventory=inventory)

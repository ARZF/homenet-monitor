"""Read-side query services and ORM-to-API conversions."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone

from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.config import ApiSettings
from app.models import AdapterStatus, CollectionRun, Device, DeviceIpHistory, Interface, TrafficSample
from app.repositories import (
    AdapterStatusRepository,
    CollectionRunRepository,
    DeviceRepository,
    TrafficRepository,
)
from app.schemas.api import (
    AdapterStatusRead,
    CollectionRunRead,
    DeviceDetail,
    DeviceIpHistoryRead,
    DeviceRead,
    InterfaceRead,
    IpfixAdapterStatusResponse,
    IpfixPersistedStatus,
    TrafficSampleRead,
    TrafficSummaryBucket,
)
from app.schemas.collector import IpfixDiagnosticView, IpfixInventorySummary
from app.services.collector import IpfixRuntimeSnapshot

IPFIX_ADAPTER = "ipfix-flow-receiver"


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("naive datetimes are not accepted; API values must be timezone-aware UTC")
    return value.astimezone(timezone.utc)


def normalize_time_range(
    from_: datetime | None, to: datetime | None, *, now: datetime
) -> tuple[datetime, datetime]:
    """Validate explicit timezone-aware range; default is the last 24 hours UTC."""
    now_utc = _utc(now)
    assert now_utc is not None
    start = _utc(from_)
    end = _utc(to)
    if start is None and end is None:
        end = now_utc
        start = end - timedelta(hours=24)
    elif start is None:
        assert end is not None
        start = end - timedelta(hours=24)
    elif end is None:
        end = now_utc
    assert start is not None and end is not None
    if start > end:
        raise ValueError("'from' must not be later than 'to'")
    return start, end


def device_read(device: Device, current_ips: list[str]) -> DeviceRead:
    return DeviceRead(
        id=device.id,
        device_id=device.device_id,
        mac_address=device.mac_address,
        hostname=device.hostname,
        vendor=device.vendor,
        first_seen=device.first_seen,
        last_seen=device.last_seen,
        identity_confidence=device.identity_confidence,
        mac_locally_administered=device.mac_locally_administered,
        metadata=dict(device.metadata_json or {}),
        current_ip_addresses=current_ips,
    )


def device_detail(device: Device, history: list[DeviceIpHistory]) -> DeviceDetail:
    current = sorted(
        {period.ip_address for period in history if period.ended_at is None}
    )
    return DeviceDetail(
        **device_read(device, current).model_dump(),
        ip_history=[DeviceIpHistoryRead.model_validate(period) for period in history],
    )


def interface_read(interface: Interface) -> InterfaceRead:
    return InterfaceRead.model_validate(interface)


def sample_read(sample: TrafficSample) -> TrafficSampleRead:
    return TrafficSampleRead(
        id=sample.id,
        timestamp=sample.timestamp,
        measurement_scope=sample.measurement_scope,
        device_id=sample.device_id,
        interface_id=sample.interface_id,
        source=sample.source,
        direction=sample.direction,
        bytes=sample.bytes,
        reliability=sample.reliability,
        confidence=sample.confidence,
        coverage=sample.coverage,
        attribution_basis=sample.attribution_basis,
        adapter=sample.adapter,
        metadata=dict(sample.metadata_json or {}),
        collection_run_id=sample.collection_run_id,
    )


def run_read(run: CollectionRun) -> CollectionRunRead:
    return CollectionRunRead(
        id=run.id,
        started_at=run.started_at,
        finished_at=run.finished_at,
        status=run.status,
        complete=run.complete,
        snmp_status=run.snmp_status,
        ipfix_status=run.ipfix_status,
        trigger=run.trigger,
        warnings=list(run.warnings or []),
        errors=list(run.errors or []),
    )


def adapter_read(row: AdapterStatus) -> AdapterStatusRead:
    return AdapterStatusRead(
        adapter_name=row.adapter_name,
        source=row.source,
        enabled=row.enabled,
        configured=row.configured,
        healthy=row.healthy,
        status=row.status,
        capabilities=dict(row.capabilities or {}),
        config=dict(row.config or {}),
        last_error=row.last_error,
        last_checked_at=row.last_checked_at,
        last_success_at=row.last_success_at,
    )


class TrafficQueryService:
    def __init__(self, session: Session) -> None:
        self._session = session
        self._traffic = TrafficRepository(session)

    def history(
        self,
        *,
        from_: datetime,
        to: datetime,
        device_id: str | None = None,
        interface_id: int | None = None,
        measurement_scope: str | None = None,
        source: str | None = None,
        direction: str | None = None,
        reliability: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[TrafficSampleRead], int]:
        rows, total = self._traffic.list_samples(
            from_=from_,
            to=to,
            device_id=device_id,
            interface_id=interface_id,
            measurement_scope=measurement_scope,
            source=source,
            direction=direction,
            reliability=reliability,
            limit=limit,
            offset=offset,
        )
        return [sample_read(row) for row in rows], total

    def summary(
        self,
        *,
        from_: datetime,
        to: datetime,
        interval: str,
        device_id: str | None = None,
        interface_id: int | None = None,
        measurement_scope: str | None = None,
        source: str | None = None,
        direction: str | None = None,
        reliability: str | None = None,
    ) -> list[TrafficSummaryBucket]:
        raw = (
            self._traffic.aggregate_hourly(
                from_=from_,
                to=to,
                device_id=device_id,
                interface_id=interface_id,
                measurement_scope=measurement_scope,
                source=source,
                direction=direction,
                reliability=reliability,
            )
            if interval == "hour"
            else self._traffic.aggregate_daily(
                from_=from_,
                to=to,
                device_id=device_id,
                interface_id=interface_id,
                measurement_scope=measurement_scope,
                source=source,
                direction=direction,
                reliability=reliability,
            )
        )
        buckets: list[TrafficSummaryBucket] = []
        for row in raw:
            if interval == "hour":
                start = datetime.strptime(row["bucket"], "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc
                )
                end = start + timedelta(hours=1)
            else:
                day = date.fromisoformat(row["bucket"])
                start = datetime.combine(day, time.min, tzinfo=timezone.utc)
                end = start + timedelta(days=1)
            buckets.append(
                TrafficSummaryBucket(
                    bucket_start=start,
                    bucket_end=end,
                    measurement_scope=row["measurement_scope"],
                    device_id=row["device_id"],
                    interface_id=row["interface_id"],
                    direction=row["direction"],
                    source=row["source"],
                    reliability=row["reliability"],
                    total_bytes=row["total_bytes"],
                )
            )
        return buckets


class AdapterQueryService:
    def __init__(self, session: Session) -> None:
        self._session = session
        self._adapters = AdapterStatusRepository(session)

    def list_adapters(self) -> list[AdapterStatusRead]:
        return [adapter_read(row) for row in self._adapters.list()]

    def ipfix_status(
        self,
        runtime: IpfixRuntimeSnapshot,
        *,
        inventory: IpfixInventorySummary | None = None,
    ) -> IpfixAdapterStatusResponse:
        """Live IPFIX configuration/runtime status plus separately kept persisted history."""
        return ipfix_status_response(
            runtime,
            persisted=self.last_persisted_ipfix_status(),
            inventory=inventory,
        )

    def last_persisted_ipfix_status(self) -> IpfixPersistedStatus | None:
        """Last persisted IPFIX observation (historical, may be a previous run)."""
        row = self._adapters.get(IPFIX_ADAPTER)
        latest = CollectionRunRepository(self._session).latest()
        return persisted_ipfix_status(row, latest)


def persisted_ipfix_status(
    row: AdapterStatus | None, latest: CollectionRun | None
) -> IpfixPersistedStatus | None:
    """Build the historical IPFIX record from the persisted adapter row / latest run."""
    ipfix_meta = None
    if latest is not None and isinstance(latest.metadata_json, dict):
        candidate = latest.metadata_json.get("ipfix")
        if isinstance(candidate, dict):
            ipfix_meta = candidate
    if row is None and not ipfix_meta:
        return None
    status = row.status if row is not None else None
    enabled = row.enabled if row is not None else None
    configured = row.configured if row is not None else None
    healthy = row.healthy if row is not None else None
    diagnostics: list[IpfixDiagnosticView] = []
    if ipfix_meta:
        try:
            health = ipfix_meta.get("health") or {}
            if ipfix_meta.get("status") is not None:
                status = str(ipfix_meta["status"])
            if ipfix_meta.get("enabled") is not None:
                enabled = bool(ipfix_meta["enabled"])
            if ipfix_meta.get("configured") is not None:
                configured = bool(ipfix_meta["configured"])
            if health.get("healthy") is not None:
                healthy = bool(health["healthy"])
            diagnostics = [
                IpfixDiagnosticView.model_validate(item)
                for item in (ipfix_meta.get("diagnostics") or [])
            ]
        except (KeyError, TypeError, ValueError, ValidationError):
            diagnostics = []
    return IpfixPersistedStatus(
        status=status,
        enabled=enabled,
        configured=configured,
        healthy=healthy,
        last_error=row.last_error if row is not None else None,
        diagnostics=diagnostics,
        last_checked_at=row.last_checked_at if row is not None else None,
        last_success_at=row.last_success_at if row is not None else None,
        collection_run_id=latest.id if latest is not None else None,
        collection_run_at=latest.started_at if latest is not None else None,
    )


_LIVE_IPFIX_STATUSES = frozenset(
    {
        "disabled",
        "configuration_error",
        "configured_not_started",
        "receiver_unavailable",
        "listening_no_traffic",
        "traffic_observed",
        "unknown",
    }
)


def ipfix_status_response(
    runtime: IpfixRuntimeSnapshot,
    *,
    persisted: IpfixPersistedStatus | None = None,
    inventory: IpfixInventorySummary | None = None,
) -> IpfixAdapterStatusResponse:
    """Map the live runtime snapshot to the API contract (never uses persisted status)."""
    status = runtime.status if runtime.status in _LIVE_IPFIX_STATUSES else "unknown"
    return IpfixAdapterStatusResponse(
        status=status,
        config_state=runtime.config_state,
        runtime_state=runtime.runtime_state,
        enabled=runtime.enabled,
        configured=runtime.configured,
        healthy=runtime.healthy,
        traffic_observed=runtime.traffic_observed,
        capabilities=runtime.capabilities,
        config=runtime.config,
        diagnostics=list(runtime.diagnostics),
        ignored_flow_counts=dict(runtime.ignored_flow_counts),
        inventory=inventory or IpfixInventorySummary(),
        last_error=runtime.last_error,
        last_persisted=persisted,
    )


def polling_settings_defaults(settings: ApiSettings) -> dict:
    return {
        "enabled": settings.poll_enabled,
        "running": False,
        "interval_seconds": settings.poll_interval_seconds,
        "last_attempt_at": None,
        "last_success_at": None,
        "last_error": None,
    }

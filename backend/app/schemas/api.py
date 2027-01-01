"""API request/response contracts (Pydantic), separate from persistence ORM models."""

from __future__ import annotations

from datetime import date, datetime
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from app.adapters.per_device_traffic import PerDeviceTrafficCapabilities
from app.schemas.collector import IpfixConfigView, IpfixDiagnosticView, IpfixInventorySummary

T = TypeVar("T")
MeasurementScopeValue = Literal["interface", "device"]
SourceValue = Literal["snmp", "ipfix"]
ReliabilityValue = Literal["exact", "sampled", "unknown"]
DirectionValue = Literal["in", "out", "upload", "download"]
IntervalValue = Literal["hour", "day"]


class Page(BaseModel, Generic[T]):
    items: list[T] = Field(default_factory=list)
    total: int = 0
    limit: int = 50
    offset: int = 0


class DeviceIpHistoryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    device_id: str
    ip_address: str
    first_seen: datetime
    last_seen: datetime
    ended_at: datetime | None = None
    source: str
    confidence: str | None = None


class DeviceRead(BaseModel):
    id: int
    device_id: str
    mac_address: str
    hostname: str | None = None
    vendor: str | None = None
    first_seen: datetime
    last_seen: datetime | None = None
    identity_confidence: str | None = None
    mac_locally_administered: bool
    metadata: dict = Field(default_factory=dict)
    current_ip_addresses: list[str] = Field(default_factory=list)


class DeviceDetail(DeviceRead):
    ip_history: list[DeviceIpHistoryRead] = Field(default_factory=list)


class InterfaceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    agent_key: str
    interface_index: int
    name: str | None = None
    description: str | None = None
    mac_address: str | None = None
    interface_type: int | None = None
    first_seen: datetime
    last_seen: datetime


class TrafficSampleRead(BaseModel):
    id: int
    timestamp: datetime
    measurement_scope: MeasurementScopeValue
    device_id: str | None = None
    interface_id: int | None = None
    source: SourceValue
    direction: DirectionValue
    bytes: int
    reliability: ReliabilityValue
    confidence: str | None = None
    coverage: Literal["complete", "partial", "unknown"]
    attribution_basis: str | None = None
    adapter: str | None = None
    metadata: dict = Field(default_factory=dict)
    collection_run_id: int | None = None


class TrafficSummaryBucket(BaseModel):
    bucket_start: datetime
    bucket_end: datetime
    measurement_scope: MeasurementScopeValue
    device_id: str | None = None
    interface_id: int | None = None
    direction: DirectionValue
    source: SourceValue
    reliability: ReliabilityValue
    total_bytes: int


class TrafficSummaryResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: datetime = Field(serialization_alias="from", validation_alias="from")
    to: datetime
    interval: IntervalValue
    buckets: list[TrafficSummaryBucket] = Field(default_factory=list)


class AdapterStatusRead(BaseModel):
    adapter_name: str
    source: SourceValue
    enabled: bool
    configured: bool
    healthy: bool
    status: str | None = None
    capabilities: dict = Field(default_factory=dict)
    config: dict = Field(default_factory=dict)
    last_error: str | None = None
    last_checked_at: datetime | None = None
    last_success_at: datetime | None = None
    status_source: Literal["persisted"] = Field(
        default="persisted",
        description=(
            "These rows are the last persisted adapter_status records (possibly written by a "
            "previous application run). Live IPFIX state is GET /adapters/ipfix/status."
        ),
    )


class IpfixPersistedStatus(BaseModel):
    """Last persisted IPFIX status (historical record, never the live runtime state).

    Written by a collection pass of this or an earlier application run; the API exposes it
    only as history so a stale status can never be mistaken for the current receiver state.
    """

    status: str | None = None
    enabled: bool | None = None
    configured: bool | None = None
    healthy: bool | None = None
    last_error: str | None = None
    diagnostics: list[IpfixDiagnosticView] = Field(default_factory=list)
    last_checked_at: datetime | None = None
    last_success_at: datetime | None = None
    collection_run_id: int | None = None
    collection_run_at: datetime | None = None
    note: str = "Persisted by a collection run (possibly a previous application run); not live state."


class IpfixAdapterStatusResponse(BaseModel):
    """Live IPFIX status: current configuration and runtime state of this process.

    ``status`` is derived from the current configuration and the live receiver:
    ``disabled``, ``configuration_error``, ``configured_not_started``,
    ``receiver_unavailable``, ``listening_no_traffic``, ``traffic_observed`` or ``unknown``.
    Persisted data from earlier collection runs is reported separately in ``last_persisted``.
    """

    status: str = "disabled"
    config_state: str = "disabled"
    runtime_state: str = "disabled"
    enabled: bool = False
    configured: bool = False
    healthy: bool = False
    traffic_observed: bool | None = None
    capabilities: PerDeviceTrafficCapabilities = Field(
        default_factory=lambda: PerDeviceTrafficCapabilities(adapter="ipfix-flow-receiver")
    )
    config: IpfixConfigView | None = None
    diagnostics: list[IpfixDiagnosticView] = Field(default_factory=list)
    ignored_flow_counts: dict[str, int] = Field(default_factory=dict)
    inventory: IpfixInventorySummary = Field(default_factory=IpfixInventorySummary)
    last_error: str | None = None
    last_persisted: IpfixPersistedStatus | None = None


class CollectionRunRead(BaseModel):
    id: int
    started_at: datetime
    finished_at: datetime
    status: Literal["success", "partial", "error"]
    complete: bool
    snmp_status: str | None = None
    ipfix_status: str | None = None
    trigger: str
    warnings: list = Field(default_factory=list)
    errors: list = Field(default_factory=list)


class DatabaseStatus(BaseModel):
    status: Literal["ok", "error"]
    path: str
    detail: str | None = None


class PollingStatus(BaseModel):
    enabled: bool = False
    running: bool = False
    interval_seconds: float = 60.0
    last_attempt_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error: str | None = None


class StatusResponse(BaseModel):
    status: Literal["ok", "degraded"]
    database: DatabaseStatus
    polling: PollingStatus = Field(default_factory=PollingStatus)
    last_collection_run: CollectionRunRead | None = None
    adapters: list[AdapterStatusRead] = Field(default_factory=list)
    last_persistence_error: str | None = None


class DateValue(BaseModel):
    date: date

"""Typed, vendor-neutral results produced by the SNMP adapter.

Fields are optional because routers expose different subsets of the standard MIBs;
``None`` always means "not supplied by the agent", never a guessed value.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, computed_field

from app.adapters.base import AdapterCapabilities, MeasurementScope
from app.core.devices import DeviceObservation, DeviceSource

from .errors import HealthStatus

SOURCE_IF_MIB = "IF-MIB"
ADAPTER_SNMP_IF_MIB = "snmp-if-mib"


class SystemInfo(BaseModel):
    """SNMPv2-MIB system group."""

    sys_descr: str | None = None
    sys_name: str | None = None
    sys_object_id: str | None = None
    sys_uptime_ticks: int | None = Field(
        default=None, description="sysUpTime in TimeTicks (1 tick = 10 ms)"
    )


class InterfaceInfo(BaseModel):
    """One interface row, keyed by the agent's original ifIndex.

    No LAN/WAN role is inferred: ``if_descr`` and ``if_name`` are kept exactly as reported.
    """

    index: int
    if_descr: str | None = None
    if_name: str | None = None
    if_phys_address: str | None = Field(
        default=None,
        description="ifPhysAddress as lowercase colon-separated hex; None if empty or unavailable",
    )
    if_type: int | None = None
    if_admin_status: int | None = None
    if_oper_status: int | None = None


class OidStatus(BaseModel):
    """An OID that was requested; ``reason`` is set for unsupported OIDs."""

    oid: str
    name: str
    reason: str | None = None


class OperationError(BaseModel):
    """A failed SNMP operation. Never contains credentials."""

    operation: str
    status: HealthStatus
    detail: str
    oid: str | None = None


class OperationWarning(BaseModel):
    """A non-fatal issue that makes the collected data incomplete (e.g. a truncated walk)."""

    operation: str
    detail: str
    oid: str | None = None


class DiscoveryResult(BaseModel):
    host: str
    port: int
    version: str
    collected_at: datetime
    snmp_available: bool = False
    system: SystemInfo | None = None
    interfaces: list[InterfaceInfo] = Field(default_factory=list)
    supported_oids: list[OidStatus] = Field(default_factory=list)
    unsupported_oids: list[OidStatus] = Field(default_factory=list)
    errors: list[OperationError] = Field(default_factory=list)
    truncated: bool = Field(
        default=False, description="True when any walk was cut short; results are incomplete"
    )
    warnings: list[OperationWarning] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def complete(self) -> bool:
        """True only when the agent answered and nothing failed or was cut short."""
        return self.snmp_available and not self.truncated and not self.errors


class SnmpCapabilities(AdapterCapabilities):
    """Capabilities reported by the IF-MIB adapter. The scope is always interface-level."""

    adapter: Literal["snmp-if-mib"] = ADAPTER_SNMP_IF_MIB
    measurement_scope: MeasurementScope = MeasurementScope.INTERFACE
    # Narrowed to False: IF-MIB counters describe interfaces and cannot be attributed to devices.
    per_device_traffic: Literal[False] = False
    counter64: bool = False
    counter32_fallback: bool = False


class TrafficCounter(BaseModel):
    """One cumulative octet counter read from an agent."""

    name: str
    oid: str = Field(description="OID of the object instance that was read")
    value: int = Field(ge=0, description="Cumulative octets")
    width: Literal[32, 64] = Field(description="Counter width in bits (Counter64 / Counter32)")
    measurement_scope: MeasurementScope = MeasurementScope.INTERFACE
    source: str = SOURCE_IF_MIB


class InterfaceTrafficCounters(BaseModel):
    """Raw interface-level counter readings for one interface.

    ``in_octets`` counts octets received *by the interface*; ``out_octets`` counts octets
    transmitted *by the interface*. They aggregate every device behind the interface, are
    not attributed to individual devices, and the interface is not classified as LAN/WAN.
    """

    interface_index: int
    in_octets: TrafficCounter | None = None
    out_octets: TrafficCounter | None = None


class TrafficCollectionResult(BaseModel):
    """Result of one interface counter collection. Incomplete data is always flagged."""

    host: str
    port: int
    version: str
    collected_at: datetime
    snmp_available: bool = False
    sys_uptime_ticks: int | None = Field(
        default=None, description="sysUpTime read with the counters; basis for reboot detection"
    )
    counters: list[InterfaceTrafficCounters] = Field(default_factory=list)
    capabilities: SnmpCapabilities = Field(default_factory=SnmpCapabilities)
    supported_oids: list[OidStatus] = Field(default_factory=list)
    unsupported_oids: list[OidStatus] = Field(default_factory=list)
    errors: list[OperationError] = Field(default_factory=list)
    truncated: bool = Field(
        default=False, description="True when any walk was cut short; results are incomplete"
    )
    warnings: list[OperationWarning] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def complete(self) -> bool:
        """True only when the agent answered and nothing failed or was cut short."""
        return self.snmp_available and not self.truncated and not self.errors


class NeighborTableResult(BaseModel):
    """Outcome of walking one IP-MIB neighbour table."""

    source: DeviceSource
    table_name: str
    table_oid: str
    status: Literal["ok", "unsupported", "error", "skipped"]
    detail: str | None = None
    observations: list[DeviceObservation] = Field(default_factory=list)
    supported_oids: list[OidStatus] = Field(default_factory=list)
    unsupported_oids: list[OidStatus] = Field(default_factory=list)
    errors: list[OperationError] = Field(default_factory=list)
    warnings: list[OperationWarning] = Field(default_factory=list)
    truncated: bool = False


class NeighborDiscoveryResult(BaseModel):
    """Result of walking the router's IP-MIB neighbour tables (device observations only)."""

    host: str
    port: int
    version: str
    collected_at: datetime
    snmp_available: bool = False
    tables: list[NeighborTableResult] = Field(default_factory=list)

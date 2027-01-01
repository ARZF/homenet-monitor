"""Normalized collector output (schema_version 1).

Raw counter readings live in ``InterfaceSnapshot.traffic``; calculated differences live
in ``InterfaceSnapshot.delta``. Interface counters are interface-level measurements and
are never presented as per-device consumption.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, computed_field

from app.adapters.base import MeasurementScope
from app.adapters.per_device_traffic import AdapterHealth, PerDeviceTrafficCapabilities
from app.adapters.snmp.errors import HealthStatus
from app.adapters.snmp.models import (
    ADAPTER_SNMP_IF_MIB,
    SOURCE_IF_MIB,
    InterfaceTrafficCounters,
    OidStatus,
    SnmpCapabilities,
    SystemInfo,
)
from app.core.device_traffic import DeviceTrafficSample
from app.core.traffic import TrafficDelta

SCHEMA_VERSION = "1"
CONFIGURATION_ERROR = "configuration_error"
GATEWAY_DETECTION_FAILED = "gateway_detection_failed"


class GatewayCandidateView(BaseModel):
    gateway: str | None = None
    interface: str | None = None
    metric: int | None = None
    is_on_link: bool = False


class GatewaySummary(BaseModel):
    """Default gateway of this host, detected from its routing table.

    Independent of the SNMP host: the detected gateway is reported, never substituted
    for the configured SNMP target.
    """

    address: str | None = None
    interface: str | None = None
    metric: int | None = None
    source: str | None = None
    candidates: list[GatewayCandidateView] = Field(default_factory=list)


class SnmpSummary(BaseModel):
    """The configured SNMP target (never the gateway unless configured so) and its health."""

    host: str | None = None
    port: int | None = None
    version: str | None = None
    available: bool = False
    status: HealthStatus | None = None


class InterfaceSnapshot(BaseModel):
    """One interface: discovery metadata, raw counters (``traffic``), calculated ``delta``."""

    index: int
    if_descr: str | None = None
    if_name: str | None = None
    if_phys_address: str | None = None
    if_type: int | None = None
    if_admin_status: int | None = None
    if_oper_status: int | None = None
    traffic: InterfaceTrafficCounters | None = None
    delta: TrafficDelta | None = Field(
        default=None, description="Computed between consecutive samples; None without a previous sample"
    )


class TrafficSummary(BaseModel):
    """Collection-level description of traffic data; raw counters live on each interface."""

    measurement_scope: MeasurementScope = MeasurementScope.INTERFACE
    adapter: str = ADAPTER_SNMP_IF_MIB
    source: str = SOURCE_IF_MIB
    per_device_traffic: Literal[False] = False
    interface_counters_collected: bool = False
    deltas_computed: bool = False
    previous_collection_at: datetime | None = None
    elapsed_seconds: float | None = None
    reboot_detected: bool = False


IpfixStatus = Literal[
    "disabled",
    "configuration_error",
    "receiver_unavailable",
    "receiver_healthy_no_attributable_traffic",
    "traffic_observed_unknown_reliability",
    "traffic_observed_sampled",
    "traffic_observed_exact",
    "traffic_observed_mixed_reliability",
]


class IpfixConfigView(BaseModel):
    """Safe IPFIX configuration summary (no credentials exist in this configuration).

    ``bind_host``/``bind_port`` are the local receiver socket. The exporter/router address
    is not configured here and is never inferred from the default gateway or SNMP host.
    """

    enabled: bool = False
    bind_host: str | None = None
    bind_port: int | None = None
    local_subnets: list[str] = Field(default_factory=list)
    router_addresses: list[str] = Field(default_factory=list)
    allowed_exporters: list[str] = Field(default_factory=list)
    template_lifetime_seconds: float | None = None
    collection_interval_seconds: float | None = None
    inventory_refresh_seconds: float | None = None
    max_datagram_bytes: int | None = None
    max_exporters: int | None = None
    max_templates_per_exporter: int | None = None
    duplicate_window: int | None = None

    @classmethod
    def from_settings(cls, settings) -> "IpfixConfigView":
        return cls(
            enabled=settings.enabled,
            bind_host=settings.bind_host,
            bind_port=settings.bind_port,
            local_subnets=[str(network) for network in settings.local_subnets],
            router_addresses=[str(address) for address in settings.router_addresses],
            allowed_exporters=[str(address) for address in settings.allowed_exporters],
            template_lifetime_seconds=settings.template_lifetime_seconds,
            collection_interval_seconds=settings.collection_interval_seconds,
            inventory_refresh_seconds=settings.inventory_refresh_seconds,
            max_datagram_bytes=settings.max_datagram_bytes,
            max_exporters=settings.max_exporters,
            max_templates_per_exporter=settings.max_templates_per_exporter,
            duplicate_window=settings.duplicate_window,
        )


class IpfixInventorySummary(BaseModel):
    """Inventory snapshot used for IPFIX attribution and its known coverage limitation."""

    device_count: int = 0
    collected_at: datetime | None = None
    refresh_interval_seconds: float | None = None
    refresh_due: bool = False
    refreshed_this_pass: bool = False
    truncated: bool = False
    source_error_count: int = 0
    error: str | None = None
    attribution_limitation: str = (
        "Attribution uses the current inventory snapshot built from the host ARP cache "
        "(recently observed local neighbours only) and optional router neighbour tables. "
        "An empty inventory is not proof that no devices exist; devices outside the snapshot "
        "remain unattributed. Coverage is never claimed as complete."
    )


class IpfixDiagnosticView(BaseModel):
    """Protocol or attribution diagnostic from the IPFIX adapter (no credentials)."""

    code: str
    detail: str
    exporter_address: str | None = None
    exporter_port: int | None = None
    observation_domain_id: int | None = None
    template_id: int | None = None
    sequence_number: int | None = None
    missing_records: int | None = None


class IpfixCollectorSummary(BaseModel):
    """Optional per-device IPFIX collection result (present only when IPFIX is enabled).

    Interface-level SNMP measurements stay in ``interfaces``/``traffic``; this section holds
    only per-device flow samples and IPFIX-specific status. Samples are kept per reliability
    level and never merged across ``exact``/``sampled``/``unknown``.
    """

    enabled: bool = True
    status: IpfixStatus = "receiver_unavailable"
    configured: bool = False
    adapter: str | None = None
    config: IpfixConfigView | None = None
    health: AdapterHealth = Field(default_factory=AdapterHealth)
    capabilities: PerDeviceTrafficCapabilities = Field(default_factory=PerDeviceTrafficCapabilities)
    samples: list[DeviceTrafficSample] = Field(default_factory=list)
    diagnostics: list[IpfixDiagnosticView] = Field(default_factory=list)
    ignored_flow_counts: dict[str, int] = Field(default_factory=dict)
    inventory: IpfixInventorySummary = Field(default_factory=IpfixInventorySummary)


class IpfixConfigReport(BaseModel):
    """Normalized output of the ``ipfix-config`` CLI command (safe configuration only)."""

    enabled: bool = False
    configured: bool = False
    config: IpfixConfigView
    notes: list[str] = Field(default_factory=list)


class CollectorError(BaseModel):
    """A failure during collection, tagged with the stage it came from. No credentials."""

    stage: Literal["gateway", "config", "snmp_health", "discovery", "traffic", "ipfix"]
    operation: str
    status: str = Field(
        description="An SNMP HealthStatus value, configuration_error, or gateway_detection_failed"
    )
    detail: str
    oid: str | None = None


class CollectorWarning(BaseModel):
    """A non-fatal issue that makes the collected data incomplete (e.g. a truncated walk)."""

    stage: Literal["discovery", "traffic", "ipfix"]
    operation: str
    detail: str
    oid: str | None = None


class CollectorResult(BaseModel):
    """One normalized collection snapshot. ``complete`` is False whenever anything is missing."""

    schema_version: Literal["1"] = SCHEMA_VERSION
    collected_at: datetime
    gateway: GatewaySummary | None = None
    snmp: SnmpSummary = Field(default_factory=SnmpSummary)
    system: SystemInfo | None = None
    interfaces: list[InterfaceSnapshot] = Field(default_factory=list)
    capabilities: SnmpCapabilities = Field(default_factory=SnmpCapabilities)
    traffic: TrafficSummary = Field(default_factory=TrafficSummary)
    unsupported_oids: list[OidStatus] = Field(default_factory=list)
    truncated: bool = False
    warnings: list[CollectorWarning] = Field(default_factory=list)
    errors: list[CollectorError] = Field(default_factory=list)
    ipfix: IpfixCollectorSummary | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Per-device IPFIX summary; omitted from serialized output while IPFIX is disabled",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def complete(self) -> bool:
        """True only when the gateway and SNMP both answered with nothing failed or truncated."""
        return (
            self.gateway is not None
            and self.gateway.address is not None
            and self.snmp.available
            and not self.truncated
            and not self.errors
        )

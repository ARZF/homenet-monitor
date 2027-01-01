"""Collector orchestration: gateway detection, SNMP discovery and interface traffic.

The detected default gateway and the SNMP host are independent: the gateway is reported
from the host routing table, while SNMP always targets the explicitly configured host.
Nothing is persisted; polling keeps only the previous samples in memory.
"""

from __future__ import annotations

import asyncio
import math
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import ValidationError

from app.adapters.flow.ipfix_adapter import IpfixAdapterConfig, IpfixTrafficAdapter
from app.adapters.per_device_traffic import AdapterHealth, PerDeviceTrafficCapabilities
from app.adapters.snmp import (
    DiscoveryResult,
    HealthStatus,
    OidStatus,
    OperationError,
    OperationWarning,
    SnmpCapabilities,
    TrafficCollectionResult,
    collect_interface_traffic,
    discover,
    health_check,
    to_traffic_samples,
)
from app.core.config import (
    IpfixSettings,
    SnmpSettings,
    config_error_detail,
    ipfix_config_error_detail,
    load_ipfix_settings,
    load_snmp_settings,
)
from app.core.device_traffic import DeviceTrafficSample, TrafficReliability
from app.core.devices import Device
from app.core.gateway import GatewayDetectionError, GatewayInfo, detect_default_gateway
from app.core.traffic import (
    TrafficSample,
    calculate_sample_delta,
    detect_reboot,
)
from app.schemas.collector import (
    CONFIGURATION_ERROR,
    GATEWAY_DETECTION_FAILED,
    CollectorError,
    CollectorResult,
    CollectorWarning,
    GatewayCandidateView,
    GatewaySummary,
    InterfaceSnapshot,
    IpfixCollectorSummary,
    IpfixConfigView,
    IpfixDiagnosticView,
    IpfixInventorySummary,
    SnmpSummary,
    TrafficSummary,
)
from app.schemas.devices import DeviceInventoryResult
from app.services.inventory import DeviceInventory


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_poll_interval(interval: float) -> float:
    """Return the interval as float, or raise ValueError unless it is positive and finite."""
    if (
        isinstance(interval, bool)
        or not isinstance(interval, (int, float))
        or not math.isfinite(interval)
        or interval <= 0
    ):
        raise ValueError(f"polling interval must be a positive number of seconds, got {interval!r}")
    return float(interval)


@dataclass
class _PreviousTraffic:
    samples: dict[str, TrafficSample]
    sys_uptime_ticks: int | None
    collected_at: datetime


@dataclass(frozen=True)
class IpfixRuntimeSnapshot:
    """Non-starting live IPFIX configuration/runtime state for status reporting."""

    status: str
    config_state: str
    runtime_state: str
    enabled: bool
    configured: bool
    healthy: bool
    config: IpfixConfigView | None
    capabilities: PerDeviceTrafficCapabilities
    diagnostics: list[IpfixDiagnosticView]
    ignored_flow_counts: dict[str, int]
    last_error: str | None
    traffic_observed: bool | None


async def ipfix_runtime_snapshot(
    *,
    adapter: Any | None = None,
    settings: IpfixSettings | None = None,
    settings_error: ValidationError | None = None,
    started: bool = False,
    start_attempted: bool = False,
    start_error: str | None = None,
    load_settings: Callable[[], IpfixSettings] = load_ipfix_settings,
) -> IpfixRuntimeSnapshot:
    """Live IPFIX configuration/runtime state without starting the receiver.

    Never calls ``start()`` and never opens sockets. It uses the given settings/state when
    present, otherwise only loads settings. A receiver that has not been started is
    reported as ``configured_not_started`` when IPFIX is enabled (never as ``disabled``);
    if runtime traffic observation cannot be determined the status is ``unknown``.
    """
    adapter_name = IpfixTrafficAdapter.name
    if settings is None and settings_error is None:
        try:
            settings = load_settings()
        except ValidationError as exc:
            settings_error = exc
    if settings_error is not None:
        detail = ipfix_config_error_detail(settings_error)
        return IpfixRuntimeSnapshot(
            status="configuration_error",
            config_state="configuration_error",
            runtime_state="not_started",
            enabled=True,
            configured=False,
            healthy=False,
            config=None,
            capabilities=PerDeviceTrafficCapabilities(adapter=adapter_name),
            diagnostics=[],
            ignored_flow_counts={},
            last_error=detail,
            traffic_observed=None,
        )
    if settings is None or not settings.enabled:
        return IpfixRuntimeSnapshot(
            status="disabled",
            config_state="disabled",
            runtime_state="disabled",
            enabled=False,
            configured=False,
            healthy=False,
            config=IpfixConfigView.from_settings(settings) if settings is not None else None,
            capabilities=PerDeviceTrafficCapabilities(adapter=adapter_name),
            diagnostics=[],
            ignored_flow_counts={},
            last_error=None,
            traffic_observed=False,
        )
    config_view = IpfixConfigView.from_settings(settings)
    if adapter is not None:
        adapter_name = getattr(adapter, "name", adapter_name)
    diagnostics = _ipfix_diagnostics(adapter)
    ignored = dict(getattr(adapter, "ignored_flow_counts", {}) or {}) if adapter is not None else {}
    if not started or adapter is None:
        if start_attempted and start_error:
            detail = start_error
            return IpfixRuntimeSnapshot(
                status="receiver_unavailable",
                config_state="configured",
                runtime_state="unavailable",
                enabled=True,
                configured=True,
                healthy=False,
                config=config_view,
                capabilities=PerDeviceTrafficCapabilities(adapter=adapter_name, configured=True),
                diagnostics=diagnostics,
                ignored_flow_counts=ignored,
                last_error=detail,
                traffic_observed=None,
            )
        return IpfixRuntimeSnapshot(
            status="configured_not_started",
            config_state="configured",
            runtime_state="not_started",
            enabled=True,
            configured=True,
            healthy=False,
            config=config_view,
            capabilities=PerDeviceTrafficCapabilities(adapter=adapter_name, configured=True),
            diagnostics=diagnostics,
            ignored_flow_counts=ignored,
            last_error=None,
            traffic_observed=None,
        )
    try:
        health = await adapter.health_check()
    except Exception as exc:
        detail = f"IPFIX health check failed: {type(exc).__name__}: {exc}"
        return IpfixRuntimeSnapshot(
            status="receiver_unavailable",
            config_state="configured",
            runtime_state="unavailable",
            enabled=True,
            configured=True,
            healthy=False,
            config=config_view,
            capabilities=PerDeviceTrafficCapabilities(adapter=adapter_name, configured=True),
            diagnostics=_ipfix_diagnostics(adapter),
            ignored_flow_counts=dict(getattr(adapter, "ignored_flow_counts", {}) or {}),
            last_error=detail,
            traffic_observed=None,
        )
    if not health.healthy:
        detail = health.detail or "IPFIX receiver is unavailable"
        return IpfixRuntimeSnapshot(
            status="receiver_unavailable",
            config_state="configured",
            runtime_state="unavailable",
            enabled=True,
            configured=True,
            healthy=False,
            config=config_view,
            capabilities=PerDeviceTrafficCapabilities(adapter=adapter_name, configured=True),
            diagnostics=_ipfix_diagnostics(adapter),
            ignored_flow_counts=dict(getattr(adapter, "ignored_flow_counts", {}) or {}),
            last_error=detail,
            traffic_observed=None,
        )
    last_error = None
    try:
        capabilities = await adapter.capabilities()
    except Exception as exc:
        capabilities = PerDeviceTrafficCapabilities(adapter=adapter_name, configured=True)
        last_error = f"IPFIX capabilities check failed: {type(exc).__name__}: {exc}"
    if capabilities.per_device_traffic and (not capabilities.configured or not health.healthy):
        capabilities = capabilities.model_copy(update={"per_device_traffic": False})
    # "traffic_observed" requires at least one valid and processable Flow Record; adapters
    # that only expose decoded-record counters (flows_seen) are the weaker fallback.
    observed_flows = getattr(adapter, "flows_eligible", None)
    if observed_flows is None:
        observed_flows = getattr(adapter, "flows_seen", None)
    if observed_flows is None:
        status = "unknown"
        traffic_observed = None
    elif int(observed_flows) > 0:
        status = "traffic_observed"
        traffic_observed = True
    else:
        status = "listening_no_traffic"
        traffic_observed = False
    return IpfixRuntimeSnapshot(
        status=status,
        config_state="configured",
        runtime_state="listening",
        enabled=True,
        configured=True,
        healthy=True,
        config=config_view,
        capabilities=capabilities,
        diagnostics=_ipfix_diagnostics(adapter),
        ignored_flow_counts=dict(getattr(adapter, "ignored_flow_counts", {}) or {}),
        last_error=last_error,
        traffic_observed=traffic_observed,
    )


async def _default_inventory_provider() -> DeviceInventoryResult:
    return await DeviceInventory().collect()


def _ipfix_status_label(
    *, healthy: bool, capabilities: PerDeviceTrafficCapabilities
) -> str:
    if not healthy:
        return "receiver_unavailable"
    if not capabilities.per_device_traffic:
        return "receiver_healthy_no_attributable_traffic"
    modes = set(capabilities.reliability_modes)
    if modes == {TrafficReliability.EXACT}:
        return "traffic_observed_exact"
    if modes == {TrafficReliability.SAMPLED}:
        return "traffic_observed_sampled"
    if not modes or modes == {TrafficReliability.UNKNOWN}:
        return "traffic_observed_unknown_reliability"
    return "traffic_observed_mixed_reliability"


def _ipfix_diagnostics(adapter: Any) -> list[IpfixDiagnosticView]:
    raw = getattr(adapter, "diagnostics", None)
    if raw is None:
        return []
    try:
        items = list(raw() if callable(raw) else raw)
    except Exception:
        return []
    views: list[IpfixDiagnosticView] = []
    for item in items:
        exporter = getattr(item, "exporter", None)
        views.append(
            IpfixDiagnosticView(
                code=str(getattr(item, "code", "diagnostic")),
                detail=str(getattr(item, "detail", "")),
                exporter_address=getattr(exporter, "address", None) if exporter is not None else None,
                exporter_port=getattr(exporter, "port", None) if exporter is not None else None,
                observation_domain_id=(
                    getattr(exporter, "observation_domain_id", None) if exporter is not None else None
                ),
                template_id=getattr(item, "template_id", None),
                sequence_number=getattr(item, "sequence_number", None),
                missing_records=getattr(item, "missing_records", None),
            )
        )
    return views


class Collector:
    """Runs collection passes, keeping the previous traffic samples in memory for deltas.

    SNMP interface traffic and optional per-device IPFIX traffic are independent sections:
    a gateway, SNMP, inventory or IPFIX failure never corrupts the other section.
    """

    def __init__(
        self,
        *,
        gateway_detector: Callable[[], GatewayInfo] = detect_default_gateway,
        settings_loader: Callable[[], SnmpSettings] = load_snmp_settings,
        clock: Callable[[], datetime] = _utc_now,
        ipfix_settings_loader: Callable[[], IpfixSettings] = load_ipfix_settings,
        ipfix_adapter_factory: (
            Callable[[IpfixAdapterConfig, Callable[[], Sequence[Device]]], Any] | None
        ) = None,
        inventory_provider: Callable[[], Awaitable[DeviceInventoryResult]] | None = None,
        inventory_refresh_seconds: float | None = None,
    ) -> None:
        if inventory_refresh_seconds is not None:
            if (
                isinstance(inventory_refresh_seconds, bool)
                or not isinstance(inventory_refresh_seconds, (int, float))
                or not math.isfinite(inventory_refresh_seconds)
                or inventory_refresh_seconds <= 0
            ):
                raise ValueError(
                    "inventory_refresh_seconds must be a positive number of seconds, "
                    f"got {inventory_refresh_seconds!r}"
                )
            inventory_refresh_seconds = float(inventory_refresh_seconds)
        self._gateway_detector = gateway_detector
        self._settings_loader = settings_loader
        self._clock = clock
        self._previous: _PreviousTraffic | None = None
        self._ipfix_settings_loader = ipfix_settings_loader
        self._inventory_provider = inventory_provider or _default_inventory_provider
        # Explicit shared inventory interval (API polling); None keeps IpfixSettings' value
        # so standalone Collector/CLI use is unchanged.
        self._inventory_refresh_seconds = inventory_refresh_seconds
        if ipfix_adapter_factory is None:
            def ipfix_adapter_factory(
                config: IpfixAdapterConfig, devices: Callable[[], Sequence[Device]]
            ) -> Any:
                return IpfixTrafficAdapter(config, devices=devices, clock=clock)

        self._ipfix_adapter_factory = ipfix_adapter_factory
        self._ipfix_settings: IpfixSettings | None = None
        self._ipfix_settings_error: ValidationError | None = None
        self._ipfix_adapter: Any | None = None
        self._ipfix_started = False
        self._ipfix_start_attempted = False
        self._ipfix_start_error: str | None = None
        self._ipfix_devices: list[Device] = []
        self._ipfix_inventory_result: DeviceInventoryResult | None = None
        self._ipfix_inventory_refreshed_at: datetime | None = None
        self._ipfix_inventory_error: str | None = None

    def reset(self) -> None:
        """Forget the in-memory SNMP baseline, so the next collection reports no deltas."""
        self._previous = None

    async def start(self) -> None:
        """Start the IPFIX receiver once if IPFIX is enabled and valid (idempotent).

        Expected failures are recorded and reported in collection results; they never raise.
        IPFIX disabled does nothing: no adapter, socket or inventory refresh is created.
        """
        if self._ipfix_started:
            return
        try:
            settings = self._ipfix_settings_loader()
        except ValidationError as exc:
            self._ipfix_settings_error = exc
            self._ipfix_settings = None
            return
        self._ipfix_settings_error = None
        self._ipfix_settings = settings
        if not settings.enabled:
            return
        self._ipfix_start_attempted = True
        if self._ipfix_adapter is None:
            try:
                adapter_config = IpfixAdapterConfig(
                    bind_host=settings.bind_host or "",
                    bind_port=settings.bind_port if settings.bind_port is not None else 0,
                    local_subnets=settings.local_subnets,
                    router_addresses=settings.router_addresses,
                    collection_interval_seconds=settings.collection_interval_seconds,
                    template_lifetime_seconds=settings.template_lifetime_seconds,
                    max_datagram_bytes=settings.max_datagram_bytes,
                    max_exporters=settings.max_exporters,
                    max_templates_per_exporter=settings.max_templates_per_exporter,
                    duplicate_window=settings.duplicate_window,
                    allowed_exporters=settings.allowed_exporters,
                )
                self._ipfix_adapter = self._ipfix_adapter_factory(
                    adapter_config, self._ipfix_device_snapshot
                )
            except Exception as exc:
                self._ipfix_start_error = f"cannot create IPFIX adapter: {type(exc).__name__}: {exc}"
                self._ipfix_adapter = None
                return
        try:
            start = getattr(self._ipfix_adapter, "start", None)
            if start is not None:
                await start()
        except Exception as exc:
            self._ipfix_start_error = str(exc) or type(exc).__name__
            self._ipfix_started = False
            return
        self._ipfix_start_error = None
        self._ipfix_started = True

    async def stop(self) -> None:
        """Stop the IPFIX receiver cleanly (idempotent); UDP sockets are released."""
        adapter = self._ipfix_adapter
        attempted = self._ipfix_start_attempted
        self._ipfix_started = False
        self._ipfix_start_attempted = False
        self._ipfix_start_error = None
        if adapter is not None and attempted:
            stop = getattr(adapter, "stop", None)
            if stop is not None:
                try:
                    await stop()
                except Exception:
                    pass  # cleanup must continue; the failure is not a credential-bearing value

    async def __aenter__(self) -> "Collector":
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.stop()

    def _ipfix_device_snapshot(self) -> Sequence[Device]:
        return tuple(self._ipfix_devices)

    async def ipfix_status(self) -> tuple[IpfixCollectorSummary | None, list[CollectorError]]:
        """Inspect IPFIX configuration and receiver health without running SNMP/gateway."""
        return await self._build_ipfix_summary(self._clock(), collect_samples=False, include_disabled=True)

    async def ipfix_runtime_status(self) -> IpfixRuntimeSnapshot:
        """Non-starting live IPFIX configuration/runtime probe for status endpoints."""
        return await ipfix_runtime_snapshot(
            adapter=self._ipfix_adapter,
            settings=self._ipfix_settings,
            settings_error=self._ipfix_settings_error,
            started=self._ipfix_started,
            start_attempted=self._ipfix_start_attempted,
            start_error=self._ipfix_start_error,
            load_settings=self._ipfix_settings_loader,
        )

    def _inventory_interval(self, settings: IpfixSettings) -> float:
        """Effective inventory snapshot refresh interval for IPFIX attribution."""
        if self._inventory_refresh_seconds is not None:
            return self._inventory_refresh_seconds
        return settings.inventory_refresh_seconds

    def _inventory_refresh_due(self, settings: IpfixSettings, now: datetime) -> bool:
        if self._ipfix_inventory_error is not None:
            return True
        if self._ipfix_inventory_refreshed_at is None:
            return True
        try:
            elapsed = (now - self._ipfix_inventory_refreshed_at).total_seconds()
        except TypeError:
            return True
        return elapsed < 0 or elapsed >= self._inventory_interval(settings)

    def _cached_inventory_summary(self, settings: IpfixSettings, now: datetime) -> IpfixInventorySummary:
        result = self._ipfix_inventory_result
        return IpfixInventorySummary(
            device_count=len(self._ipfix_devices),
            collected_at=result.collected_at if result is not None else None,
            refresh_interval_seconds=self._inventory_interval(settings),
            refresh_due=self._inventory_refresh_due(settings, now),
            refreshed_this_pass=False,
            truncated=result.truncated if result is not None else False,
            source_error_count=len(result.errors) if result is not None else 0,
            error=self._ipfix_inventory_error,
        )

    async def _ensure_ipfix_inventory(
        self, settings: IpfixSettings, now: datetime
    ) -> tuple[IpfixInventorySummary, list[CollectorError]]:
        """Refresh the inventory snapshot only when first needed or due (explicit interval)."""
        errors: list[CollectorError] = []
        refreshed_this_pass = False
        if self._inventory_refresh_due(settings, now):
            try:
                result = await self._inventory_provider()
            except Exception as exc:
                self._ipfix_inventory_error = (
                    f"inventory refresh failed: {type(exc).__name__}: {exc}"
                )
                errors.append(
                    CollectorError(
                        stage="ipfix",
                        operation="refresh_inventory",
                        status="inventory_error",
                        detail=self._ipfix_inventory_error,
                    )
                )
            else:
                self._ipfix_inventory_result = result
                self._ipfix_devices = list(result.devices)
                self._ipfix_inventory_refreshed_at = now
                self._ipfix_inventory_error = None
                refreshed_this_pass = True
        summary = self._cached_inventory_summary(settings, now)
        summary.refreshed_this_pass = refreshed_this_pass
        if refreshed_this_pass:
            summary.refresh_due = False
        return summary, errors

    async def _build_ipfix_summary(
        self, now: datetime, *, collect_samples: bool, include_disabled: bool = False
    ) -> tuple[IpfixCollectorSummary | None, list[CollectorError]]:
        await self.start()
        if self._ipfix_settings_error is not None:
            detail = ipfix_config_error_detail(self._ipfix_settings_error)
            summary = IpfixCollectorSummary(
                enabled=True,
                status="configuration_error",
                configured=False,
                adapter=IpfixTrafficAdapter.name,
                config=None,
                health=AdapterHealth(healthy=False, detail=detail),
                capabilities=PerDeviceTrafficCapabilities(adapter=IpfixTrafficAdapter.name),
                inventory=IpfixInventorySummary(),
            )
            return summary, [
                CollectorError(
                    stage="config",
                    operation="load_ipfix_settings",
                    status=CONFIGURATION_ERROR,
                    detail=detail,
                )
            ]
        settings = self._ipfix_settings
        if settings is None or not settings.enabled:
            if include_disabled:
                inventory = (
                    IpfixInventorySummary(
                        refresh_interval_seconds=(
                            settings.inventory_refresh_seconds if settings is not None else None
                        ),
                        refresh_due=True,
                    )
                )
                summary = IpfixCollectorSummary(
                    enabled=False,
                    status="disabled",
                    configured=False,
                    adapter=IpfixTrafficAdapter.name,
                    config=IpfixConfigView.from_settings(settings) if settings is not None else None,
                    health=AdapterHealth(healthy=False, detail="IPFIX is disabled"),
                    capabilities=PerDeviceTrafficCapabilities(adapter=IpfixTrafficAdapter.name),
                    inventory=inventory,
                )
                return summary, []
            return None, []

        config_view = IpfixConfigView.from_settings(settings)
        errors: list[CollectorError] = []
        adapter = self._ipfix_adapter
        adapter_name = getattr(adapter, "name", IpfixTrafficAdapter.name)
        if collect_samples:
            inventory, inventory_errors = await self._ensure_ipfix_inventory(settings, now)
            errors.extend(inventory_errors)
        else:
            inventory = self._cached_inventory_summary(settings, now)

        diagnostics = _ipfix_diagnostics(adapter)
        ignored = dict(getattr(adapter, "ignored_flow_counts", {}) or {}) if adapter is not None else {}
        if not self._ipfix_started or adapter is None:
            detail = self._ipfix_start_error or "IPFIX receiver is not running"
            errors.append(
                CollectorError(
                    stage="ipfix",
                    operation="start_receiver",
                    status="receiver_unavailable",
                    detail=detail,
                )
            )
            return (
                IpfixCollectorSummary(
                    enabled=True,
                    status="receiver_unavailable",
                    configured=True,
                    adapter=adapter_name,
                    config=config_view,
                    health=AdapterHealth(healthy=False, detail=detail),
                    capabilities=PerDeviceTrafficCapabilities(adapter=adapter_name, configured=True),
                    diagnostics=diagnostics,
                    ignored_flow_counts=ignored,
                    inventory=inventory,
                ),
                errors,
            )

        try:
            health = await adapter.health_check()
        except Exception as exc:
            detail = f"IPFIX health check failed: {type(exc).__name__}: {exc}"
            errors.append(
                CollectorError(
                    stage="ipfix", operation="health_check", status="adapter_error", detail=detail
                )
            )
            health = AdapterHealth(healthy=False, detail=detail)
        try:
            capabilities = await adapter.capabilities()
        except Exception as exc:
            detail = f"IPFIX capabilities check failed: {type(exc).__name__}: {exc}"
            errors.append(
                CollectorError(
                    stage="ipfix", operation="capabilities", status="adapter_error", detail=detail
                )
            )
            capabilities = PerDeviceTrafficCapabilities(adapter=adapter_name, configured=True)
        # Same conservative gating as advertised_capabilities(): unavailable/unhealthy or
        # unconfigured adapters never advertise per-device traffic.
        if capabilities.per_device_traffic and (not capabilities.configured or not health.healthy):
            capabilities = capabilities.model_copy(update={"per_device_traffic": False})

        samples: list[DeviceTrafficSample] = []
        if not health.healthy:
            errors.append(
                CollectorError(
                    stage="ipfix",
                    operation="health_check",
                    status="unhealthy",
                    detail=health.detail or "IPFIX adapter is unhealthy",
                )
            )
        elif collect_samples:
            try:
                samples = list(await adapter.collect())
            except Exception as exc:
                detail = f"IPFIX collect failed: {type(exc).__name__}: {exc}"
                errors.append(
                    CollectorError(
                        stage="ipfix", operation="collect", status="adapter_error", detail=detail
                    )
                )
                samples = []

        diagnostics = _ipfix_diagnostics(adapter)
        ignored = dict(getattr(adapter, "ignored_flow_counts", {}) or {})
        summary = IpfixCollectorSummary(
            enabled=True,
            status=_ipfix_status_label(healthy=health.healthy, capabilities=capabilities),
            configured=True,
            adapter=adapter_name,
            config=config_view,
            health=health,
            capabilities=capabilities,
            samples=samples,
            diagnostics=diagnostics,
            ignored_flow_counts=ignored,
            inventory=inventory,
        )
        return summary, errors

    async def collect(self) -> CollectorResult:
        """Run one collection pass. Expected failures become result fields, never exceptions."""
        collected_at = self._clock()
        errors: list[CollectorError] = []
        warnings: list[CollectorWarning] = []

        # 1. Gateway: independent of SNMP; a failure here never blocks SNMP collection.
        gateway = self._detect_gateway(errors)

        # 2. SNMP configuration: missing or invalid settings become a configuration error.
        settings: SnmpSettings | None = None
        try:
            settings = self._settings_loader()
        except ValidationError as exc:
            errors.append(
                CollectorError(
                    stage="config",
                    operation="load_snmp_settings",
                    status=CONFIGURATION_ERROR,
                    detail=config_error_detail(exc),
                )
            )

        snmp = SnmpSummary()
        discovery: DiscoveryResult | None = None
        traffic: TrafficCollectionResult | None = None

        if settings is not None:
            snmp = SnmpSummary(host=settings.host, port=settings.port, version=settings.version)
            # 3. SNMP availability. "unsupported_oid" still proves the agent answered.
            health = await health_check(settings)
            snmp.status = health.status
            if health.status in (HealthStatus.OK, HealthStatus.UNSUPPORTED_OID):
                # 4./5. Discovery and counter collection reuse their existing modules.
                discovery = await discover(settings)
                traffic = await collect_interface_traffic(settings)
            else:
                errors.append(
                    CollectorError(
                        stage="snmp_health",
                        operation="health_check",
                        status=health.status.value,
                        detail=health.detail or "SNMP health check failed",
                    )
                )

        # 6. Capabilities, warnings, errors, unsupported OIDs and truncation.
        truncated = False
        if discovery is not None:
            errors.extend(_collector_errors("discovery", discovery.errors))
            warnings.extend(_collector_warnings("discovery", discovery.warnings))
            truncated = truncated or discovery.truncated
        if traffic is not None:
            errors.extend(_collector_errors("traffic", traffic.errors))
            warnings.extend(_collector_warnings("traffic", traffic.warnings))
            truncated = truncated or traffic.truncated

        snmp.available = bool(
            (discovery is not None and discovery.snmp_available)
            or (traffic is not None and traffic.snmp_available)
        )
        unsupported = _merge_unsupported(
            discovery.unsupported_oids if discovery is not None else [],
            traffic.unsupported_oids if traffic is not None else [],
        )

        # 7. Normalize interfaces and compute deltas against the in-memory baseline.
        previous = self._previous
        samples = (
            {sample.target_id: sample for sample in to_traffic_samples(traffic, timestamp=collected_at)}
            if traffic is not None
            else {}
        )
        uptime = _uptime_ticks(discovery, traffic)
        reboot_detected = (
            detect_reboot(previous.sys_uptime_ticks, uptime) if previous is not None else False
        )
        interfaces = _build_interfaces(discovery, traffic, samples, previous, reboot_detected)

        if samples:
            # Only a pass with real readings replaces the baseline; a failed pass keeps the
            # old one so the next good pass is still compared against real previous values.
            self._previous = _PreviousTraffic(
                samples=samples, sys_uptime_ticks=uptime, collected_at=collected_at
            )

        deltas_computed = any(item.delta is not None for item in interfaces)
        baseline = previous if deltas_computed else None
        traffic_summary = TrafficSummary(
            interface_counters_collected=bool(samples),
            deltas_computed=deltas_computed,
            previous_collection_at=baseline.collected_at if baseline is not None else None,
            elapsed_seconds=(
                _positive_elapsed(baseline.collected_at, collected_at)
                if baseline is not None
                else None
            ),
            reboot_detected=reboot_detected,
        )

        # 8. Optional per-device IPFIX section. Independent of SNMP: failures become
        # errors in the IPFIX section without altering gateway/interfaces/deltas.
        ipfix_summary: IpfixCollectorSummary | None = None
        try:
            ipfix_summary, ipfix_errors = await self._build_ipfix_summary(
                collected_at, collect_samples=True
            )
        except Exception as exc:
            ipfix_errors = [
                CollectorError(
                    stage="ipfix",
                    operation="collect_ipfix",
                    status="adapter_error",
                    detail=f"{type(exc).__name__}: {exc}",
                )
            ]
            ipfix_summary = IpfixCollectorSummary(
                enabled=True,
                status="receiver_unavailable",
                configured=False,
                adapter=IpfixTrafficAdapter.name,
                health=AdapterHealth(healthy=False, detail="IPFIX integration error"),
            )
        errors.extend(ipfix_errors)

        return CollectorResult(
            collected_at=collected_at,
            gateway=gateway,
            snmp=snmp,
            system=discovery.system if discovery is not None else None,
            interfaces=interfaces,
            capabilities=traffic.capabilities if traffic is not None else SnmpCapabilities(),
            traffic=traffic_summary,
            unsupported_oids=unsupported,
            truncated=truncated,
            warnings=warnings,
            errors=errors,
            ipfix=ipfix_summary,
        )

    async def poll(
        self,
        *,
        interval: float,
        iterations: int | None = None,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
    ) -> AsyncIterator[CollectorResult]:
        """Collect now, then every ``interval`` seconds (in memory only, nothing persisted).

        ``iterations`` bounds the number of collections; None polls until cancelled. When
        IPFIX is enabled the receiver starts once before the first collection and is
        stopped cleanly on exhaustion, error/cancellation (Ctrl+C), or explicit close.
        """
        interval = validate_poll_interval(interval)
        if iterations is not None and iterations < 1:
            raise ValueError(f"iterations must be at least 1, got {iterations!r}")

        await self.start()
        count = 0
        try:
            while True:
                yield await self.collect()
                count += 1
                if iterations is not None and count >= iterations:
                    return
                await sleep(interval)
        finally:
            await self.stop()

    def _detect_gateway(self, errors: list[CollectorError]) -> GatewaySummary | None:
        try:
            info = self._gateway_detector()
        except GatewayDetectionError as exc:
            errors.append(
                CollectorError(
                    stage="gateway",
                    operation="detect_default_gateway",
                    status=GATEWAY_DETECTION_FAILED,
                    detail=str(exc),
                )
            )
            return None
        return GatewaySummary(
            address=info.gateway,
            interface=info.interface,
            metric=info.metric,
            source=info.source,
            candidates=[
                GatewayCandidateView(
                    gateway=candidate.gateway,
                    interface=candidate.interface,
                    metric=candidate.metric,
                    is_on_link=candidate.is_on_link,
                )
                for candidate in info.candidates
            ],
        )


def _collector_errors(
    stage: Literal["discovery", "traffic"], items: Sequence[OperationError]
) -> list[CollectorError]:
    return [
        CollectorError(
            stage=stage, operation=item.operation, status=item.status.value, detail=item.detail, oid=item.oid
        )
        for item in items
    ]


def _collector_warnings(
    stage: Literal["discovery", "traffic"], items: Sequence[OperationWarning]
) -> list[CollectorWarning]:
    return [
        CollectorWarning(stage=stage, operation=item.operation, detail=item.detail, oid=item.oid)
        for item in items
    ]


def _merge_unsupported(*groups: Sequence[OidStatus]) -> list[OidStatus]:
    seen: set[tuple[str, str, str | None]] = set()
    merged: list[OidStatus] = []
    for group in groups:
        for item in group:
            key = (item.oid, item.name, item.reason)
            if key not in seen:
                seen.add(key)
                merged.append(item)
    return merged


def _uptime_ticks(
    discovery: DiscoveryResult | None, traffic: TrafficCollectionResult | None
) -> int | None:
    """sysUpTime closest to the counters: the traffic pass reading, else discovery's."""
    if traffic is not None and traffic.sys_uptime_ticks is not None:
        return traffic.sys_uptime_ticks
    if discovery is not None and discovery.system is not None:
        return discovery.system.sys_uptime_ticks
    return None


def _positive_elapsed(previous: datetime, current: datetime) -> float | None:
    try:
        elapsed = (current - previous).total_seconds()
    except TypeError:  # mixed naive and aware timestamps: no reliable elapsed time
        return None
    return elapsed if elapsed > 0 else None


def _build_interfaces(
    discovery: DiscoveryResult | None,
    traffic: TrafficCollectionResult | None,
    samples: dict[str, TrafficSample],
    previous: _PreviousTraffic | None,
    reboot_detected: bool,
) -> list[InterfaceSnapshot]:
    """Join discovery metadata, raw counters and (when a baseline exists) computed deltas."""
    info_by_index = {item.index: item for item in (discovery.interfaces if discovery else [])}
    counters_by_index = {item.interface_index: item for item in (traffic.counters if traffic else [])}

    snapshots: list[InterfaceSnapshot] = []
    for index in sorted(set(info_by_index) | set(counters_by_index)):
        info = info_by_index.get(index)
        sample = samples.get(f"interface:{index}")
        delta = None
        if previous is not None and sample is not None:
            delta = calculate_sample_delta(
                previous.samples.get(sample.target_id),
                sample,
                reboot_detected=reboot_detected,
            )
        snapshots.append(
            InterfaceSnapshot(
                index=index,
                if_descr=info.if_descr if info is not None else None,
                if_name=info.if_name if info is not None else None,
                if_phys_address=info.if_phys_address if info is not None else None,
                if_type=info.if_type if info is not None else None,
                if_admin_status=info.if_admin_status if info is not None else None,
                if_oper_status=info.if_oper_status if info is not None else None,
                traffic=counters_by_index.get(index),
                delta=delta,
            )
        )
    return snapshots

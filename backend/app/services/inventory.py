"""Device inventory: merges the host ARP cache, SNMP neighbour tables and optional DHCP providers.

This is a separate subsystem from traffic collection: it never reads traffic counters,
never attributes traffic to devices and never verifies liveness. Missing SNMP
configuration is not fatal here; the inventory degrades to local ARP discovery and
reports the SNMP sources as ``not_configured``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone

from pydantic import ValidationError

from app.adapters.arp import ArpCacheResult, ArpDiscoveryError, discover_arp_cache
from app.adapters.dhcp import DhcpLease, DhcpLeaseProvider
from app.adapters.snmp import OidStatus, discover_neighbors
from app.adapters.snmp.models import NeighborTableResult
from app.core.config import SnmpSettings, config_error_detail, load_snmp_settings
from app.core.devices import (
    Confidence,
    DeviceObservation,
    DeviceSource,
    merge_observations,
    normalize_ipv4,
    normalize_mac,
)
from app.schemas.devices import (
    DeviceDiscoveryError,
    DeviceDiscoveryWarning,
    DeviceInventoryResult,
    SourceReport,
)

_SNMP_TABLE_SOURCES = (DeviceSource.SNMP_IP_NET_TO_MEDIA, DeviceSource.SNMP_IP_NET_TO_PHYSICAL)
# Leases are reported second-hand by a provider and are not verified against the device.
_DHCP_CONFIDENCE = Confidence.MEDIUM


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class DeviceInventory:
    """Runs one device inventory pass. Expected failures become result fields."""

    def __init__(
        self,
        *,
        arp_discoverer: Callable[..., ArpCacheResult] = discover_arp_cache,
        settings_loader: Callable[[], SnmpSettings] = load_snmp_settings,
        dhcp_providers: Sequence[DhcpLeaseProvider] = (),
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._arp_discoverer = arp_discoverer
        self._settings_loader = settings_loader
        self._dhcp_providers = tuple(dhcp_providers)
        self._clock = clock

    async def collect(self) -> DeviceInventoryResult:
        collected_at = self._clock()
        observations: list[DeviceObservation] = []
        sources: list[SourceReport] = []
        errors: list[DeviceDiscoveryError] = []
        warnings: list[DeviceDiscoveryWarning] = []
        unsupported: list[OidStatus] = []
        truncated = False

        # 1. Host ARP cache: local, needs no router configuration.
        try:
            arp = self._arp_discoverer(timestamp=collected_at)
        except ArpDiscoveryError as exc:
            detail = str(exc)
            errors.append(
                DeviceDiscoveryError(
                    stage="arp_cache",
                    operation="discover_arp_cache",
                    status="arp_cache_unavailable",
                    detail=detail,
                )
            )
            sources.append(SourceReport(source=DeviceSource.ARP_CACHE, status="error", detail=detail))
        else:
            observations.extend(arp.observations)
            sources.append(
                SourceReport(
                    source=DeviceSource.ARP_CACHE,
                    status="ok" if arp.observations else "empty",
                    observations=len(arp.observations),
                    detail=f"method: {arp.method}",
                )
            )

        # 2. SNMP neighbour tables on the configured router, when SNMP is configured.
        try:
            settings: SnmpSettings | None = self._settings_loader()
        except ValidationError as exc:
            settings = None
            detail = config_error_detail(exc)
            for source in _SNMP_TABLE_SOURCES:
                sources.append(
                    SourceReport(source=source, status="not_configured", detail=detail)
                )
        if settings is not None:
            neighbors = await discover_neighbors(settings)
            for table in neighbors.tables:
                observations.extend(table.observations)
                unsupported.extend(table.unsupported_oids)
                truncated = truncated or table.truncated
                errors.extend(_errors_from_table(table))
                warnings.extend(_warnings_from_table(table))
                sources.append(
                    SourceReport(
                        source=table.source,
                        status=table.status,
                        observations=len(table.observations),
                        detail=table.detail,
                    )
                )

        # 3. Optional DHCP lease providers (none implemented yet; no lease data is invented).
        await self._collect_dhcp(collected_at, observations, sources, errors)

        devices, conflicts = merge_observations(observations, discovery_timestamp=collected_at)
        return DeviceInventoryResult(
            collected_at=collected_at,
            devices=devices,
            conflicts=conflicts,
            sources=sources,
            unsupported_oids=unsupported,
            truncated=truncated,
            warnings=warnings,
            errors=errors,
        )

    async def _collect_dhcp(
        self,
        collected_at: datetime,
        observations: list[DeviceObservation],
        sources: list[SourceReport],
        errors: list[DeviceDiscoveryError],
    ) -> None:
        if not self._dhcp_providers:
            sources.append(
                SourceReport(
                    source=DeviceSource.DHCP_LEASES,
                    status="not_configured",
                    detail="no DHCP lease provider is implemented or configured",
                )
            )
            return

        found = 0
        failed = False
        for provider in self._dhcp_providers:
            try:
                leases = await provider.discover_leases()
            except Exception as exc:  # pluggable boundary: any provider failure is a source error
                failed = True
                errors.append(
                    DeviceDiscoveryError(
                        stage="dhcp_leases",
                        operation=f"discover_leases ({provider.name})",
                        status="provider_error",
                        detail=f"{type(exc).__name__}: {exc}",
                    )
                )
                continue
            for lease in leases:
                observation = _observation_from_lease(lease, collected_at)
                if observation is not None:
                    observations.append(observation)
                    found += 1

        sources.append(
            SourceReport(
                source=DeviceSource.DHCP_LEASES,
                status="ok" if found else ("error" if failed else "empty"),
                observations=found,
                detail="providers: " + ", ".join(provider.name for provider in self._dhcp_providers),
            )
        )


def _observation_from_lease(lease: DhcpLease, timestamp: datetime) -> DeviceObservation | None:
    """Map a lease to an observation, or None without a usable MAC (no IP-only identities)."""
    if lease.mac_address is None:
        return None
    mac_address = normalize_mac(lease.mac_address)
    ip_address = normalize_ipv4(lease.ip_address)
    if mac_address is None or ip_address is None:
        return None
    return DeviceObservation(
        source=DeviceSource.DHCP_LEASES,
        ip_address=ip_address,
        mac_address=mac_address,
        confidence=_DHCP_CONFIDENCE,
        observed_at=timestamp,
        hostname=lease.hostname or None,
        last_seen=lease.last_seen,
    )


def _errors_from_table(table: NeighborTableResult) -> list[DeviceDiscoveryError]:
    return [
        DeviceDiscoveryError(
            stage="snmp_neighbors",
            operation=error.operation,
            status=error.status.value,
            detail=error.detail,
            oid=error.oid,
        )
        for error in table.errors
    ]


def _warnings_from_table(table: NeighborTableResult) -> list[DeviceDiscoveryWarning]:
    return [
        DeviceDiscoveryWarning(
            stage="snmp_neighbors", operation=warning.operation, detail=warning.detail, oid=warning.oid
        )
        for warning in table.warnings
    ]

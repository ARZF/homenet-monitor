"""Independent Inventory Snapshot contract used to persist inventory data.

This module never touches Collector internals or SQLAlchemy. It only carries normalized
values already produced by the existing inventory merge logic (``Device``, observations,
conflicts, source reports) plus interface metadata and the collection timestamp.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime, timezone

from pydantic import AwareDatetime, BaseModel, Field

from app.core.config import DEFAULT_INVENTORY_REFRESH_SECONDS
from app.core.devices import Device, IdentityConflict
from app.schemas.collector import CollectorResult, IpfixInventorySummary
from app.schemas.devices import DeviceInventoryResult, SourceReport
from app.services.inventory import DeviceInventory


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class InventoryInterface(BaseModel):
    """One interface observation to persist (ifIndex scoped by ``agent_key``)."""

    agent_key: str = Field(min_length=1)
    interface_index: int = Field(ge=0)
    name: str | None = None
    description: str | None = None
    mac_address: str | None = None
    interface_type: int | None = None
    observed_at: AwareDatetime


class InventorySnapshot(BaseModel):
    """Normalized inventory data for one collection cycle.

    ``devices`` already contain MAC-identity, observations, sources, confidence and
    ambiguity flags from the existing merge logic; this contract does not re-implement
    device identification. Empty ``devices`` is a valid snapshot and is not proof that no
    devices exist. ``conflicts`` and ``truncated`` are carried for persistence metadata.
    """

    collected_at: AwareDatetime
    devices: list[Device] = Field(default_factory=list)
    conflicts: list[IdentityConflict] = Field(default_factory=list)
    interfaces: list[InventoryInterface] = Field(default_factory=list)
    sources: list[SourceReport] = Field(default_factory=list)
    truncated: bool = False

    @classmethod
    def from_inventory_result(
        cls,
        result: DeviceInventoryResult,
        *,
        interfaces: Sequence[InventoryInterface] = (),
    ) -> "InventorySnapshot":
        return cls(
            collected_at=result.collected_at,
            devices=list(result.devices),
            conflicts=list(result.conflicts),
            interfaces=list(interfaces),
            sources=list(result.sources),
            truncated=result.truncated,
        )


def interfaces_from_collector_result(result: CollectorResult) -> list[InventoryInterface]:
    """Normalize SNMP interface metadata from a CollectorResult into snapshot items."""
    host = result.snmp.host
    port = result.snmp.port
    if host is None or port is None:
        return []
    agent_key = f"{host}:{port}"
    items: list[InventoryInterface] = []
    for interface in result.interfaces:
        items.append(
            InventoryInterface(
                agent_key=agent_key,
                interface_index=interface.index,
                name=interface.if_name,
                description=interface.if_descr,
                mac_address=interface.if_phys_address,
                interface_type=interface.if_type,
                observed_at=result.collected_at,
            )
        )
    return items


def snapshot_from_sources(
    inventory_result: DeviceInventoryResult | None,
    collector_result: CollectorResult | None = None,
) -> InventorySnapshot:
    """Combine an inventory result and collector interface metadata into a snapshot."""
    interfaces = (
        interfaces_from_collector_result(collector_result) if collector_result is not None else []
    )
    if inventory_result is not None:
        return InventorySnapshot.from_inventory_result(inventory_result, interfaces=interfaces)
    if collector_result is not None:
        return InventorySnapshot(collected_at=collector_result.collected_at, interfaces=interfaces)
    raise ValueError("an inventory_result or collector_result is required to build a snapshot")


async def _default_inventory_result() -> DeviceInventoryResult:
    return await DeviceInventory().collect()


class InventorySnapshotService:
    """Caches inventory results and refreshes them on an explicit interval.

    The API polling cycle owns inventory refresh and calls it independently of IPFIX:
    every cycle checks the interval (``get_inventory_result``), and the Collector's IPFIX
    attribution reads the same cached snapshot through ``provider_for_collector`` without
    triggering a second refresh. On a refresh error the last cached result is kept
    (conservative); the error is exposed via ``last_error``. Never opens sockets/DB.
    """

    def __init__(
        self,
        *,
        provider: Callable[[], Awaitable[DeviceInventoryResult]] | None = None,
        refresh_interval_seconds: float = DEFAULT_INVENTORY_REFRESH_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if refresh_interval_seconds <= 0:
            raise ValueError("refresh_interval_seconds must be positive")
        self._provider = provider or _default_inventory_result
        self._refresh_interval = float(refresh_interval_seconds)
        self._clock = clock or _utc_now
        self._result: DeviceInventoryResult | None = None
        self._refreshed_at: datetime | None = None
        self._last_error: str | None = None
        self._refresh_count = 0
        self._lock = asyncio.Lock()

    @property
    def last_error(self) -> str | None:
        return self._last_error

    @property
    def refreshed_at(self) -> datetime | None:
        return self._refreshed_at

    @property
    def refresh_interval_seconds(self) -> float:
        return self._refresh_interval

    @property
    def refresh_count(self) -> int:
        """Number of successful provider refreshes performed by this service."""
        return self._refresh_count

    def cached_result(self) -> DeviceInventoryResult | None:
        return self._result

    def is_refresh_due(self, *, now: datetime | None = None) -> bool:
        """True when the next polling cycle will call the provider (interval elapsed)."""
        stamp = self._stamp(now)
        return not (
            self._result is not None
            and self._refreshed_at is not None
            and 0 <= (stamp - self._refreshed_at).total_seconds() < self._refresh_interval
        )

    def inventory_summary(self, *, now: datetime | None = None) -> IpfixInventorySummary:
        """Non-refreshing summary of the cached snapshot for live status reporting."""
        result = self._result
        return IpfixInventorySummary(
            device_count=len(result.devices) if result is not None else 0,
            collected_at=result.collected_at if result is not None else None,
            refresh_interval_seconds=self._refresh_interval,
            refresh_due=self.is_refresh_due(now=now),
            refreshed_this_pass=False,
            truncated=result.truncated if result is not None else False,
            source_error_count=len(result.errors) if result is not None else 0,
            error=self._last_error,
        )

    async def provider_for_collector(self) -> DeviceInventoryResult:
        """Inventory provider for Collector's IPFIX attribution using the shared cache.

        The polling cycle refreshes this cache independently of IPFIX; Collector must not
        trigger a second refresh in the same cycle. On a failed refresh with no cached data
        the recorded error is raised so Collector can report it; stale valid data is reused.
        """
        if self._result is not None:
            return self._result
        if self._last_error is not None:
            raise RuntimeError(self._last_error)
        return await self.get_inventory_result(now=self._clock())

    def _stamp(self, now: datetime | None) -> datetime:
        stamp = now or self._clock()
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        return stamp

    async def get_inventory_result(self, *, now: datetime | None = None) -> DeviceInventoryResult:
        stamp = self._stamp(now)
        if (
            self._result is not None
            and self._refreshed_at is not None
            and 0 <= (stamp - self._refreshed_at).total_seconds() < self._refresh_interval
        ):
            return self._result
        async with self._lock:
            if (
                self._result is not None
                and self._refreshed_at is not None
                and 0 <= (stamp - self._refreshed_at).total_seconds() < self._refresh_interval
            ):
                return self._result
            try:
                result = await self._provider()
            except Exception as exc:
                self._last_error = f"inventory refresh failed: {type(exc).__name__}: {exc}"
                raise
            self._result = result
            self._refreshed_at = stamp
            self._last_error = None
            self._refresh_count += 1
            return result

    async def snapshot_for(
        self,
        collector_result: CollectorResult,
        *,
        now: datetime | None = None,
        refresh: bool = True,
    ) -> InventorySnapshot:
        interfaces = interfaces_from_collector_result(collector_result)
        if refresh:
            try:
                result = await self.get_inventory_result(now=now)
            except Exception:
                result = self._result
        else:
            result = self._result
        if result is None:
            # Persist SNMP/interface data even when inventory refresh fails; devices already
            # in the DB stay untouched and no device is fabricated.
            return InventorySnapshot(
                collected_at=collector_result.collected_at, interfaces=interfaces
            )
        return InventorySnapshot.from_inventory_result(result, interfaces=interfaces)

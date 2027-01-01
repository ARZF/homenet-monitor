"""Normalized device inventory output (schema_version 1).

The inventory is a separate subsystem from traffic collection: results never contain
per-device traffic and always state ``traffic_attribution_available = false``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.adapters.snmp.models import OidStatus
from app.core.devices import Device, DeviceSource, IdentityConflict

SCHEMA_VERSION = "1"

SourceStatus = Literal["ok", "empty", "unsupported", "not_configured", "error", "skipped"]


class SourceReport(BaseModel):
    """Outcome of one discovery source during an inventory run."""

    source: DeviceSource
    status: SourceStatus
    observations: int = 0
    detail: str | None = None


class DeviceDiscoveryError(BaseModel):
    """A failed discovery operation. Never contains credentials."""

    stage: Literal["arp_cache", "snmp_neighbors", "dhcp_leases"]
    operation: str
    status: str
    detail: str
    oid: str | None = None


class DeviceDiscoveryWarning(BaseModel):
    """A non-fatal issue that makes the inventory incomplete (e.g. a truncated walk)."""

    stage: Literal["snmp_neighbors"]
    operation: str
    detail: str
    oid: str | None = None


class DeviceInventoryResult(BaseModel):
    """One device inventory snapshot built from the host ARP cache, router neighbour tables
    and (in future) DHCP lease providers. Liveness is never asserted and no traffic is
    ever attributed to a device."""

    schema_version: Literal["1"] = SCHEMA_VERSION
    collected_at: datetime
    traffic_attribution_available: Literal[False] = Field(
        default=False,
        description="Always False: this inventory never measures or attributes traffic to devices",
    )
    devices: list[Device] = Field(default_factory=list)
    conflicts: list[IdentityConflict] = Field(default_factory=list)
    sources: list[SourceReport] = Field(default_factory=list)
    unsupported_oids: list[OidStatus] = Field(default_factory=list)
    truncated: bool = False
    warnings: list[DeviceDiscoveryWarning] = Field(default_factory=list)
    errors: list[DeviceDiscoveryError] = Field(default_factory=list)

"""Contract for per-device traffic adapters.

This module defines the interface, its capability model and the health result only; no
collection protocol is implemented here. Future flow-export receivers (IPFIX, NetFlow,
sFlow), OpenWrt/nlbwmon pullers, gateway conntrack readers and vendor API adapters implement
``PerDeviceTrafficAdapter``.

Nothing in this contract assumes SNMP, OpenWrt, Linux, NetFlow/IPFIX or exact accounting:
sources, directions, reliability modes, LAN-local traffic separation and identity basis are
all reported explicitly per adapter. Capabilities are never implied by an adapter object
merely existing: ``per_device_traffic`` defaults to False and is only advertised when the
adapter reports itself configured, healthy and able to provide per-device traffic (see
``advertised_capabilities``).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, Field, model_validator

from app.adapters.base import MeasurementScope
from app.core.device_traffic import (
    DeviceIdentityBasis,
    DeviceTrafficSample,
    DeviceTrafficSource,
    TrafficDirection,
    TrafficReliability,
)


class AdapterHealth(BaseModel):
    """Result of an adapter health check. ``healthy`` means the source is usable right now."""

    healthy: bool = False
    detail: str | None = None


class PerDeviceTrafficCapabilities(BaseModel):
    """What a per-device traffic adapter can currently provide.

    Everything defaults to the conservative "nothing available" state. When
    ``per_device_traffic`` is True the descriptive fields are required, so the flag can
    never be claimed without saying how the data would be produced and how reliable it is.
    """

    adapter: str | None = Field(default=None, description="Adapter identifier, e.g. 'ipfix-flow-receiver'")
    measurement_scope: Literal[MeasurementScope.DEVICE] = MeasurementScope.DEVICE
    configured: bool = Field(
        default=False,
        description="True only when the adapter has valid configuration; required for per_device_traffic",
    )
    per_device_traffic: bool = False
    supported_sources: list[DeviceTrafficSource] = Field(default_factory=list)
    supported_directions: list[TrafficDirection] = Field(default_factory=list)
    reliability_modes: list[TrafficReliability] = Field(default_factory=list)
    separates_lan_local_traffic: bool = Field(
        default=False,
        description="True when LAN-local traffic can be excluded so values cover internet traffic only",
    )
    identity_basis: DeviceIdentityBasis | None = Field(
        default=None, description="Whether raw records are keyed by MAC address or by IP address"
    )

    @model_validator(mode="after")
    def _require_details_when_available(self) -> PerDeviceTrafficCapabilities:
        if self.per_device_traffic:
            missing = [
                name
                for name, value in (
                    ("supported_sources", self.supported_sources),
                    ("supported_directions", self.supported_directions),
                    ("reliability_modes", self.reliability_modes),
                )
                if not value
            ]
            if self.identity_basis is None:
                missing.append("identity_basis")
            if not self.configured:
                missing.append("configured")
            if missing:
                raise ValueError("per_device_traffic=True requires: " + ", ".join(missing))
        return self


@runtime_checkable
class PerDeviceTrafficAdapter(Protocol):
    """Async source of per-device traffic samples.

    ``name`` identifies the adapter in provenance. Implementations choose their own
    protocol and scope; nothing here assumes a particular router, OS or export format.
    """

    name: str

    async def capabilities(self) -> PerDeviceTrafficCapabilities:
        """Report what this adapter can currently provide, after checking its configuration."""
        ...

    async def health_check(self) -> AdapterHealth:
        """Check whether the underlying source is reachable and usable right now."""
        ...

    async def collect(self) -> Sequence[DeviceTrafficSample]:
        """Collect samples attributed to inventory device_ids."""
        ...


async def advertised_capabilities(adapter: PerDeviceTrafficAdapter) -> PerDeviceTrafficCapabilities:
    """Return the capabilities an adapter may actually claim right now.

    ``per_device_traffic`` stays True only when the adapter reports itself configured and
    able to provide per-device traffic AND its health check passes. An adapter object that
    exists but is unconfigured, or whose source is unreachable, is advertised as unavailable.
    """
    capabilities = await adapter.capabilities()
    if not capabilities.per_device_traffic:
        return capabilities
    if not capabilities.configured:
        # Defence in depth for capability objects built without validation.
        return capabilities.model_copy(update={"per_device_traffic": False})
    health = await adapter.health_check()
    if not health.healthy:
        return capabilities.model_copy(update={"per_device_traffic": False})
    return capabilities

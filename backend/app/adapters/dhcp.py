"""Extensible interface for future DHCP lease providers.

No provider is implemented here: this module defines the contract and its models only and
never produces lease data. Future providers (vendor router APIs, dnsmasq/Kea lease files,
...) implement ``DhcpLeaseProvider`` and can be passed to ``DeviceInventory``; until one
is configured, the inventory reports the DHCP source as ``not_configured``.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Protocol, runtime_checkable

from pydantic import BaseModel


class DhcpLease(BaseModel):
    """One lease as reported by a DHCP source. Only include fields the provider really knows."""

    ip_address: str
    mac_address: str | None = None
    hostname: str | None = None
    expires_at: datetime | None = None
    last_seen: datetime | None = None


@runtime_checkable
class DhcpLeaseProvider(Protocol):
    """Async source of DHCP leases. ``name`` identifies the provider in provenance."""

    name: str

    async def discover_leases(self) -> Sequence[DhcpLease]:
        """Return the leases this provider currently knows about."""
        ...

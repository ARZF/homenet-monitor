"""Device identity, observations and conservative source merging.

Identity is anchored on MAC addresses because they are the strongest identity evidence
available from ARP caches and router neighbour tables. IP addresses are attributes of a
device, never its identity. A MAC address is not a permanent hardware identifier either:
randomized (locally administered) MACs change, and a changed MAC appears as a new device
because there is no reliable way to link it back to the same physical device.

Nothing here measures traffic or liveness: devices are never marked online and no traffic
is ever attributed to them.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

_HEX_DIGITS = frozenset("0123456789abcdef")
_BROADCAST_IPV4 = ipaddress.IPv4Address("255.255.255.255")


class Confidence(str, Enum):
    """How strongly one source vouches for a single IP<->MAC binding (not for identity)."""

    HIGH = "high"  # observed directly by this host (its own ARP cache)
    MEDIUM = "medium"  # reported second-hand (router neighbour table, lease provider)
    LOW = "low"  # weakest: a merged device whose IP is claimed by another MAC as well


_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


class OnlineStatus(str, Enum):
    """Only UNKNOWN is produced today: ARP caches, neighbour tables and leases can be stale."""

    ONLINE = "online"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


class DeviceSource(str, Enum):
    """Where an observation came from."""

    ARP_CACHE = "arp_cache"  # this host's ARP/neighbour cache
    SNMP_IP_NET_TO_MEDIA = "snmp_ip_net_to_media"  # IP-MIB ipNetToMediaTable (IPv4)
    SNMP_IP_NET_TO_PHYSICAL = "snmp_ip_net_to_physical"  # IP-MIB ipNetToPhysicalTable (IPv4 rows)
    DHCP_LEASES = "dhcp_leases"  # future DHCP lease providers


class DeviceObservation(BaseModel):
    """One source's claim that an IP address was bound to a MAC address at ``observed_at``."""

    source: DeviceSource
    ip_address: str
    mac_address: str
    confidence: Confidence
    observed_at: datetime
    interface_index: int | None = Field(default=None, description="ifIndex when the source reports one")
    entry_type: str | None = Field(default=None, description="e.g. dynamic, static, local")
    state: str | None = Field(default=None, description="source-reported state, e.g. a neighbour cache state")
    hostname: str | None = None
    last_seen: datetime | None = Field(
        default=None, description="Only set when the source reports a real last-seen time"
    )


class Device(BaseModel):
    device_id: str = Field(
        description=(
            "Identity key derived from the MAC address, e.g. 'mac:aa:bb:cc:dd:ee:ff'. Not an IP "
            "address and not a permanent hardware identity: a randomized MAC yields a new id."
        )
    )
    mac_address: str
    mac_locally_administered: bool = Field(
        description=(
            "True when the MAC has the locally-administered bit set (typical for randomized MACs); "
            "such MACs may change and do not identify a physical device"
        )
    )
    ip_addresses: list[str] = Field(default_factory=list)
    hostname: str | None = None
    sources: list[DeviceSource] = Field(default_factory=list)
    observations: list[DeviceObservation] = Field(default_factory=list)
    confidence: Confidence
    online_status: OnlineStatus = OnlineStatus.UNKNOWN
    ambiguous: bool = Field(
        default=False, description="True when another MAC was reported at one of this device's IP addresses"
    )
    last_seen: datetime | None = Field(
        default=None, description="Only set when a source reported an actual last-seen time; None otherwise"
    )
    discovery_timestamp: datetime


class IdentityConflict(BaseModel):
    """An IP address that different observations claim for different MAC addresses."""

    kind: Literal["same_ip_different_macs"] = "same_ip_different_macs"
    ip_address: str
    mac_addresses: list[str]
    sources: list[DeviceSource]
    detail: str


def mac_from_octets(raw: bytes) -> str | None:
    """Canonical MAC from raw bytes, or None unless it is a usable unicast 6-octet MAC."""
    if len(raw) != 6 or raw[0] & 0x01 or raw == b"\x00" * 6:
        return None  # wrong length, multicast/broadcast, or all-zero placeholder
    return ":".join(f"{octet:02x}" for octet in raw)


def normalize_mac(value: str) -> str | None:
    """Canonical lowercase colon-separated MAC from common text forms, or None if unusable."""
    text = value.strip().lower().replace("-", ":")
    if ":" in text:
        parts = text.split(":")
        if len(parts) != 6 or any(not 1 <= len(part) <= 2 for part in parts):
            return None
        digits = "".join(part.zfill(2) for part in parts)
    elif "." in text:  # Cisco style aabb.ccdd.eeff
        parts = text.split(".")
        if len(parts) != 3 or any(len(part) != 4 for part in parts):
            return None
        digits = "".join(parts)
    else:
        digits = text
    if len(digits) != 12 or any(character not in _HEX_DIGITS for character in digits):
        return None
    return mac_from_octets(bytes.fromhex(digits))


def normalize_ipv4(value: str) -> str | None:
    """Canonical IPv4 string, or None for invalid, unspecified, multicast or broadcast addresses."""
    try:
        address = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return None
    if address.is_unspecified or address.is_multicast or address == _BROADCAST_IPV4:
        return None
    return str(address)


def is_locally_administered(mac_address: str) -> bool:
    """True when the locally-administered bit is set (typical for randomized MAC addresses)."""
    return bool(int(mac_address.split(":", 1)[0], 16) & 0x02)


def merge_observations(
    observations: Sequence[DeviceObservation], *, discovery_timestamp: datetime
) -> tuple[list[Device], list[IdentityConflict]]:
    """Conservatively merge observations into devices.

    Rules:
    - identity is the MAC address; IP addresses are attributes, never identity
    - one MAC seen at several IPs is one device with several addresses (not a conflict)
    - one IP seen with different MACs is a conflict: those MACs are never merged into one
      device, both devices keep their own observations and are flagged ``ambiguous``
    - exact duplicate observations (same source, IP, MAC and interface) are kept once
    - ``online_status`` stays UNKNOWN and traffic is never inferred here
    """
    unique: list[DeviceObservation] = []
    seen: set[tuple] = set()
    for observation in observations:
        key = (
            observation.source,
            observation.ip_address,
            observation.mac_address,
            observation.interface_index,
        )
        if key not in seen:
            seen.add(key)
            unique.append(observation)

    macs_by_ip: dict[str, set[str]] = {}
    sources_by_ip: dict[str, set[DeviceSource]] = {}
    for observation in unique:
        macs_by_ip.setdefault(observation.ip_address, set()).add(observation.mac_address)
        sources_by_ip.setdefault(observation.ip_address, set()).add(observation.source)

    conflicts: list[IdentityConflict] = []
    ambiguous_macs: set[str] = set()
    for ip_address in sorted(macs_by_ip):
        macs = macs_by_ip[ip_address]
        if len(macs) < 2:
            continue
        ambiguous_macs.update(macs)
        conflicts.append(
            IdentityConflict(
                ip_address=ip_address,
                mac_addresses=sorted(macs),
                sources=sorted(sources_by_ip[ip_address], key=lambda source: source.value),
                detail=(
                    f"IP {ip_address} was reported with {len(macs)} different MAC addresses; "
                    "the claims are kept separate and not merged"
                ),
            )
        )

    observations_by_mac: dict[str, list[DeviceObservation]] = {}
    for observation in unique:
        observations_by_mac.setdefault(observation.mac_address, []).append(observation)

    devices: list[Device] = []
    for mac_address in sorted(observations_by_mac):
        items = observations_by_mac[mac_address]
        ambiguous = mac_address in ambiguous_macs
        best = max(items, key=lambda item: _CONFIDENCE_RANK[item.confidence]).confidence
        hostname = next((item.hostname for item in items if item.hostname), None)
        seen_times = [item.last_seen for item in items if item.last_seen is not None]
        devices.append(
            Device(
                device_id=f"mac:{mac_address}",
                mac_address=mac_address,
                mac_locally_administered=is_locally_administered(mac_address),
                ip_addresses=sorted({item.ip_address for item in items}),
                hostname=hostname,
                sources=sorted({item.source for item in items}, key=lambda source: source.value),
                observations=list(items),
                confidence=Confidence.LOW if ambiguous else best,
                online_status=OnlineStatus.UNKNOWN,
                ambiguous=ambiguous,
                last_seen=max(seen_times) if seen_times else None,
                discovery_timestamp=discovery_timestamp,
            )
        )
    return devices, conflicts

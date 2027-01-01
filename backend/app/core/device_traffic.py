"""Vendor-neutral per-device traffic models and device attribution.

These models describe traffic attributed to one inventory device (``counter_scope="device"``).
They are independent of any collection protocol (flow export, conntrack, vendor API, ...).

Three properties are deliberately kept separate:

- ``reliability``: how the bytes were measured (a counted flow/packet counter vs a sampled
  estimate vs unknown). "exact" is only used when the measurement is explicitly known not
  to be sampled; absence of sampling information yields "unknown", never "exact". "exact"
  does not guarantee agreement with what an ISP bills or counts.
- ``coverage``: whether every relevant flow of the device passes the observation point.
  Partial or unknown coverage must never be presented as the device's complete usage.
- ``confidence`` and the attribution model: how sure we are that the traffic belongs to
  the device it was attributed to.

Samples are only ever attributed to an inventory ``device_id``; IP addresses are never
device identity. Attribution is ``attributed``, ``unknown`` or ``ambiguous``, and traffic
is never silently assigned when identity evidence is missing or contradictory.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator

from app.adapters.base import MeasurementScope
from app.core.devices import Confidence, Device, normalize_ipv4, normalize_mac


class DeviceTrafficSource(str, Enum):
    """Where a per-device measurement came from (the adapter's underlying data source)."""

    IPFIX = "ipfix"
    NETFLOW_V9 = "netflow_v9"
    SFLOW = "sflow"
    OPENWRT_NLBWMON = "openwrt_nlbwmon"
    GATEWAY_CONNTRACK = "gateway_conntrack"
    HOST_CONNTRACK = "host_conntrack"
    VENDOR_API = "vendor_api"


class AttributionBasis(str, Enum):
    """How traffic was attributed to a device."""

    PRE_NAT_LAN_FLOW = "pre_nat_lan_flow"  # flow records observed on the LAN side, before NAT
    ROUTER_CONNTRACK = "router_conntrack"  # connection tracking on the router / NAT gateway
    HOST_CONNTRACK = "host_conntrack"  # connection tracking on a host acting as gateway
    VENDOR_COUNTER = "vendor_counter"  # per-client counter kept by the router vendor


class TrafficDirection(str, Enum):
    """Direction relative to the device: upload = sent by the device, download = received."""

    UPLOAD = "upload"
    DOWNLOAD = "download"


class TrafficReliability(str, Enum):
    """How the byte count was measured. A sampled estimate is never exact.

    ``UNKNOWN`` is the safe default: when the exporter gives no sampling information the
    measurement must not be presented as exact. ``EXACT`` requires explicit evidence that
    the counters were not sampled (e.g. every-packet selection indicators).
    """

    EXACT = "exact"  # counted per packet/flow and explicitly known not to be sampled
    SAMPLED = "sampled"  # statistical estimate from sampled packets
    UNKNOWN = "unknown"  # sampling status not established; never present as exact


class TrafficCoverage(str, Enum):
    """Whether all of a device's relevant internet traffic passes the observation point."""

    COMPLETE = "complete"  # every relevant flow of the device is expected to be observed
    PARTIAL = "partial"  # only part of the device's traffic is observed
    UNKNOWN = "unknown"  # the adapter cannot state its coverage; never claim complete usage


class DeviceIdentityBasis(str, Enum):
    """What an adapter's raw records are keyed by before attribution to an inventory device."""

    MAC = "mac"  # keyed by MAC address (strongest available identity evidence)
    IP = "ip"  # keyed by IP address only; needs IP->device attribution and DHCP changes matter


class DeviceTrafficSample(BaseModel):
    """Traffic measured for one inventory device at one instant, in one direction.

    ``device_id`` is an inventory device id (e.g. ``mac:aa:bb:...``), never an IP address.
    ``counter_scope`` is always ``device``.
    """

    device_id: str = Field(min_length=1, description="Inventory device id; never an IP address")
    source: DeviceTrafficSource
    attribution_basis: AttributionBasis
    direction: TrafficDirection
    bytes: int = Field(ge=0, description="Bytes counted in this direction for this device")
    timestamp: AwareDatetime = Field(
        description="Timezone-aware timestamp of the measurement; naive datetimes are rejected"
    )
    counter_scope: Literal[MeasurementScope.DEVICE] = MeasurementScope.DEVICE
    reliability: TrafficReliability
    confidence: Confidence | None = Field(
        default=None,
        description="Confidence that the traffic belongs to this device; independent of reliability",
    )
    coverage: TrafficCoverage = Field(
        default=TrafficCoverage.UNKNOWN,
        description=(
            "Whether all of the device's relevant traffic passes the observation point; "
            "independent of reliability"
        ),
    )
    adapter: str | None = Field(
        default=None, description="Adapter identifier, when the source reports one"
    )


class AttributionStatus(str, Enum):
    """Outcome of mapping an observation to an inventory device."""

    ATTRIBUTED = "attributed"  # exactly one inventory device matched
    UNKNOWN = "unknown"  # no inventory device could be matched
    AMBIGUOUS = "ambiguous"  # several inventory devices matched; traffic is NOT assigned


class IdentityEvidence(str, Enum):
    """Which identity evidence matched the inventory device."""

    MAC = "mac"
    IP = "ip"


class DeviceAttribution(BaseModel):
    """Result of attributing one observation to an inventory device.

    Only ``attributed`` results carry a ``device_id``. ``ambiguous`` results list the
    competing candidates and never pick one. IP matching uses the current inventory
    snapshot only; timestamped IP ownership history (DHCP leases, past neighbour
    observations) is not available yet, so IP-based attribution is weaker than MAC-based.
    """

    status: AttributionStatus
    device_id: str | None = Field(default=None, description="Set only when status is attributed")
    candidate_device_ids: list[str] = Field(
        default_factory=list, description="Competing devices for ambiguous results"
    )
    matched_by: IdentityEvidence | None = None
    ip_address: str | None = Field(
        default=None, description="The normalized IP address the observation referred to, if any"
    )
    confidence: Confidence | None = Field(default=None, description="Confidence in the mapping to the device")
    detail: str | None = None

    @model_validator(mode="after")
    def _check_consistency(self) -> DeviceAttribution:
        if self.status is AttributionStatus.ATTRIBUTED:
            if not self.device_id or self.matched_by is None:
                raise ValueError("attributed results require device_id and matched_by")
            if self.candidate_device_ids:
                raise ValueError("attributed results must not list candidate_device_ids")
        elif self.device_id is not None or self.matched_by is not None:
            raise ValueError("only attributed results may carry device_id and matched_by")
        if self.status is AttributionStatus.AMBIGUOUS and len(self.candidate_device_ids) < 2:
            raise ValueError("ambiguous results require at least two candidate_device_ids")
        if self.status is AttributionStatus.UNKNOWN and self.candidate_device_ids:
            raise ValueError("unknown results must not list candidate_device_ids")
        return self


def resolve_device_attribution(
    *,
    devices: Sequence[Device],
    mac_address: str | None = None,
    ip_address: str | None = None,
) -> DeviceAttribution:
    """Attribute a traffic observation to an inventory device without guessing.

    - A usable MAC address is authoritative: it must match an inventory device exactly,
      otherwise the result is ``unknown`` (no fallback to IP). An unusable MAC string is
      refused the same way.
    - Without a MAC, the IP address is matched against the devices' *current* IP addresses.
      One match is attributed with ``medium`` confidence, because the inventory is only a
      snapshot and historical IP ownership is not tracked yet. Several matches are
      ``ambiguous``; none is ``unknown``.
    - The returned ``device_id`` is always an inventory device_id, never an IP address.
    """
    normalized_ip = normalize_ipv4(ip_address) if ip_address is not None else None

    if mac_address is not None:
        normalized_mac = normalize_mac(mac_address)
        if normalized_mac is None:
            return DeviceAttribution(
                status=AttributionStatus.UNKNOWN,
                ip_address=normalized_ip,
                detail=f"MAC address {mac_address!r} is not a usable unicast MAC address",
            )
        matches = [device for device in devices if device.mac_address == normalized_mac]
        if len(matches) == 1:
            return DeviceAttribution(
                status=AttributionStatus.ATTRIBUTED,
                device_id=matches[0].device_id,
                matched_by=IdentityEvidence.MAC,
                ip_address=normalized_ip,
                confidence=Confidence.HIGH,
            )
        if len(matches) > 1:
            return DeviceAttribution(
                status=AttributionStatus.AMBIGUOUS,
                candidate_device_ids=sorted(device.device_id for device in matches),
                ip_address=normalized_ip,
                confidence=Confidence.LOW,
                detail=f"MAC address {normalized_mac} matches {len(matches)} inventory devices",
            )
        # A known MAC that is not in the inventory is never re-interpreted through its IP.
        return DeviceAttribution(
            status=AttributionStatus.UNKNOWN,
            ip_address=normalized_ip,
            detail=f"MAC address {normalized_mac} is not present in the device inventory",
        )

    if ip_address is not None and normalized_ip is None:
        return DeviceAttribution(
            status=AttributionStatus.UNKNOWN,
            detail=f"IP address {ip_address!r} is not a usable IPv4 address",
        )
    if normalized_ip is None:
        return DeviceAttribution(
            status=AttributionStatus.UNKNOWN,
            detail="no identity evidence: supply a MAC address or an IP address",
        )

    matches = [device for device in devices if normalized_ip in device.ip_addresses]
    if len(matches) == 1:
        return DeviceAttribution(
            status=AttributionStatus.ATTRIBUTED,
            device_id=matches[0].device_id,
            matched_by=IdentityEvidence.IP,
            ip_address=normalized_ip,
            confidence=Confidence.MEDIUM,
            detail=(
                "attributed through the current inventory IP mapping; no timestamped IP "
                "ownership history is available yet, so older samples may be misattributed"
            ),
        )
    if len(matches) > 1:
        return DeviceAttribution(
            status=AttributionStatus.AMBIGUOUS,
            candidate_device_ids=sorted(device.device_id for device in matches),
            ip_address=normalized_ip,
            confidence=Confidence.LOW,
            detail=(
                f"IP address {normalized_ip} currently maps to {len(matches)} inventory devices; "
                "traffic is not assigned"
            ),
        )
    return DeviceAttribution(
        status=AttributionStatus.UNKNOWN,
        ip_address=normalized_ip,
        detail=f"IP address {normalized_ip} does not map to any inventory device",
    )

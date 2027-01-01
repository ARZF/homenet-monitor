"""IPFIX per-device traffic adapter (RFC 7011 flow records over UDP).

Implements ``PerDeviceTrafficAdapter`` on top of ``IpfixParser`` and ``IpfixUdpReceiver``:
datagrams are decoded into FlowRecords, classified against explicit local subnets (IPv4
only) and aggregated per LAN client IP and direction. On ``collect()`` the IP buckets are
attributed to inventory devices with the shared ``resolve_device_attribution`` logic and
returned as ``DeviceTrafficSample`` objects.

Honesty rules:

- ``per_device_traffic`` is advertised only when the adapter is configured, the UDP
  receiver is running AND at least one exported flow with a LAN-side client address has
  been observed. A healthy socket without exporter evidence is not enough.
- IPFIX flow records carry IP addresses, not MACs. If the exporter observes traffic after
  NAT (only the router's public WAN address is visible), no flow has a local-subnet
  endpoint: nothing is attributed and the capability stays unavailable.
- Samples report the reliability established by the parser's sampling verdict:
  ``sampled`` when sampling is indicated (in the flow record or an associated Options
  Data Record), ``exact`` only on explicit evidence that packets were not skipped, and
  ``unknown`` when no sampling information is available (the default; absence of sampling
  information is not treated as proof of unsampled export). ``coverage`` is always
  ``unknown``, because completeness cannot be established from the receiver alone
  (observation point, loss and flow timeouts are unknown). Samples are bucketed separately
  per reliability so sampled/unknown/exact bytes are never mixed in one sample.
- Templates with RFC 5103 Reverse Information Elements (PEN 29305) are rejected by the
  parser with a ``biflow_unsupported`` diagnostic and contribute no traffic.
- Unknown or ambiguous attribution never produces a sample; it is retained as a diagnostic.

Duplicate and loss handling: exact duplicate datagrams (same sequence number, export time
and content) within the parser's bounded per-exporter window are ignored. Everything else
is processed as received: UDP loss, reordering, retransmitted flow exports and repeated
exports of cumulative (total) counters are not repaired, so totals are never claimed to be
loss-free. Aggregation is by receipt time, not by flow timestamps.
"""

from __future__ import annotations

import ipaddress
from collections import deque
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network

from pydantic import BaseModel, Field, field_validator

from app.adapters.per_device_traffic import (
    AdapterHealth,
    PerDeviceTrafficCapabilities,
)
from app.core.device_traffic import (
    AttributionBasis,
    AttributionStatus,
    DeviceIdentityBasis,
    DeviceTrafficSample,
    DeviceTrafficSource,
    TrafficCoverage,
    TrafficDirection,
    TrafficReliability,
    resolve_device_attribution,
)
from app.core.devices import Confidence, Device

from .ipfix import (
    DatagramResult,
    ExporterKey,
    FlowRecord,
    IpfixDiagnostic,
    IpfixParser,
    SamplingEvidence,
)
from .receiver import IpfixUdpReceiver

_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_CONFIDENCE_RANK = {None: -1, Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}
# Bounds adapter memory if a misbehaving exporter reports huge numbers of distinct client IPs.
_MAX_TRACKED_CLIENT_IPS = 1024
_RELIABILITY_BY_SAMPLING = {
    SamplingEvidence.UNKNOWN: TrafficReliability.UNKNOWN,
    SamplingEvidence.UNSAMPLED: TrafficReliability.EXACT,
    SamplingEvidence.SAMPLED: TrafficReliability.SAMPLED,
}


class IpfixAdapterNotConfigured(RuntimeError):
    """Raised when operations requiring configuration are used on an unconfigured adapter."""


class IpfixAdapterConfig(BaseModel):
    """Explicit configuration for the IPFIX adapter.

    Security-sensitive values (bind address, bind port, local subnets) have no defaults and
    must be configured; the receiver never binds to all interfaces implicitly.
    """

    bind_host: str = Field(
        min_length=1,
        description="Local address the UDP receiver binds to (e.g. '127.0.0.1' or a LAN address of this host)",
    )
    bind_port: int = Field(
        ge=0,
        le=65535,
        description="UDP port the receiver binds to (IPFIX usually uses 4739; 0 lets the OS pick an ephemeral port)",
    )
    local_subnets: list[IPv4Network] = Field(
        min_length=1,
        description="LAN client subnets in IPv4 CIDR notation, used to classify upload/download and exclude LAN-local traffic",
    )
    router_addresses: list[IPv4Address] = Field(
        default_factory=list,
        description="LAN-side router/gateway addresses; their flows are not counted as client traffic",
    )
    collection_interval_seconds: float = Field(
        gt=0,
        description="Intended cadence between collect() calls; the adapter aggregates by receipt time and drains on collect()",
    )
    max_datagram_bytes: int = Field(default=65535, ge=16, le=65535)
    template_lifetime_seconds: float = Field(default=1800.0, gt=0)
    max_exporters: int = Field(default=256, ge=1)
    max_templates_per_exporter: int = Field(default=512, ge=1)
    duplicate_window: int = Field(default=64, ge=0)
    allowed_exporters: list[IPv4Address] = Field(
        default_factory=list,
        description=(
            "Optional IPv4 exporter allowlist (HOMENET_IPFIX_ALLOWED_EXPORTERS); empty keeps "
            "current behavior (any reachable source is accepted). This is a source-address "
            "filter for unauthenticated UDP, not authentication."
        ),
    )

    @field_validator("bind_host")
    @classmethod
    def _validate_bind_host(cls, value: str) -> str:
        host = value.strip()
        if not host:
            raise ValueError("bind_host must not be empty")
        return host


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class IpfixTrafficAdapter:
    """Per-device traffic adapter for IPFIX v10 flow exports (``PerDeviceTrafficAdapter``).

    ``devices`` supplies the current inventory snapshot (default: none); the adapter never
    keeps its own device identity and never assumes historical IP ownership.
    """

    name = "ipfix-flow-receiver"

    def __init__(
        self,
        config: IpfixAdapterConfig | None = None,
        *,
        devices: Callable[[], Sequence[Device]] = lambda: (),
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._config = config
        self._devices = devices
        self._clock = clock
        self._pending: dict[tuple[str, TrafficDirection, TrafficReliability], int] = {}
        self._observed_reliabilities: set[TrafficReliability] = set()
        self._ignored_flows: dict[str, int] = {}
        self._flows_seen = 0
        self._flows_eligible = 0
        self._eligible_client_ips: set[str] = set()
        self._attribution_diagnostics: deque[IpfixDiagnostic] = deque(maxlen=100)
        self._parser: IpfixParser | None = None
        self._receiver: IpfixUdpReceiver | None = None
        self._local_networks: tuple[IPv4Network, ...] = ()
        self._router_addresses: frozenset[IPv4Address] = frozenset()
        self._allowed_exporters: frozenset[IPv4Address] = frozenset()
        self._subnet_edge_addresses: frozenset[IPv4Address] = frozenset()
        if config is not None:
            self._allowed_exporters = frozenset(config.allowed_exporters)
            self._parser = IpfixParser(
                template_lifetime_seconds=config.template_lifetime_seconds,
                max_exporters=config.max_exporters,
                max_templates_per_exporter=config.max_templates_per_exporter,
                duplicate_window=config.duplicate_window,
            )
            self._receiver = IpfixUdpReceiver(
                host=config.bind_host,
                port=config.bind_port,
                handler=self._on_datagram,
                max_datagram_bytes=config.max_datagram_bytes,
            )
            self._local_networks = tuple(config.local_subnets)
            self._router_addresses = frozenset(config.router_addresses)
            self._subnet_edge_addresses = frozenset(
                edge
                for network in self._local_networks
                for edge in (network.network_address, network.broadcast_address)
            )

    # -- lifecycle and inspection ------------------------------------------

    @property
    def configured(self) -> bool:
        return self._config is not None

    @property
    def parser(self) -> IpfixParser | None:
        return self._parser

    @property
    def receiver(self) -> IpfixUdpReceiver | None:
        return self._receiver

    @property
    def collection_interval_seconds(self) -> float | None:
        return self._config.collection_interval_seconds if self._config is not None else None

    @property
    def ignored_flow_counts(self) -> dict[str, int]:
        """Counts of ignored flow records by reason (classification diagnostics)."""
        return dict(self._ignored_flows)

    @property
    def flows_seen(self) -> int:
        """Number of decoded Flow Records received by this adapter instance so far."""
        return self._flows_seen

    @property
    def flows_eligible(self) -> int:
        """Number of decoded Flow Records that were valid and processable.

        A record counts only when it carried octets and a usable IPv4 LAN-side client
        endpoint (not a non-client/router/LAN-local address). Rejected records are counted
        in ``ignored_flow_counts`` instead. Attribution to a device is a separate step and
        does not change this counter.
        """
        return self._flows_eligible

    @property
    def diagnostics(self) -> list[IpfixDiagnostic]:
        """Recent protocol diagnostics followed by recent attribution diagnostics."""
        protocol = self._parser.diagnostics if self._parser is not None else []
        return list(protocol) + list(self._attribution_diagnostics)

    async def start(self) -> None:
        if self._receiver is None:
            raise IpfixAdapterNotConfigured("IPFIX adapter is not configured")
        await self._receiver.start()

    async def stop(self) -> None:
        if self._receiver is not None:
            await self._receiver.stop()

    # -- PerDeviceTrafficAdapter contract ----------------------------------

    async def capabilities(self) -> PerDeviceTrafficCapabilities:
        if self._config is None or self._receiver is None:
            return PerDeviceTrafficCapabilities(adapter=self.name)
        # Evidence required: LAN-side client flows were observed AND their client IP
        # resolves to an inventory device. A running socket alone (or WAN-only flows) is
        # not enough to advertise per-device traffic.
        available = (
            self._receiver.running
            and bool(self._eligible_client_ips)
            and self._has_attributable_lan_flow(list(self._devices()))
        )
        reliability_modes = (
            sorted(self._observed_reliabilities, key=lambda mode: mode.value)
            if self._observed_reliabilities
            else [TrafficReliability.UNKNOWN]
        )
        return PerDeviceTrafficCapabilities(
            adapter=self.name,
            configured=True,
            per_device_traffic=available,
            supported_sources=[DeviceTrafficSource.IPFIX],
            supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
            reliability_modes=reliability_modes,
            separates_lan_local_traffic=True,
            identity_basis=DeviceIdentityBasis.IP,
        )

    async def health_check(self) -> AdapterHealth:
        if self._config is None or self._receiver is None:
            return AdapterHealth(healthy=False, detail="IPFIX adapter is not configured")
        if not self._receiver.running:
            return AdapterHealth(
                healthy=False, detail="IPFIX UDP receiver is not running (call start() first)"
            )
        local = self._receiver.local_address
        where = f"{local[0]}:{local[1]}" if local is not None else f"{self._config.bind_host}:{self._config.bind_port}"
        return AdapterHealth(
            healthy=True,
            detail=(
                f"UDP receiver listening on {where}; datagrams={self._receiver.datagrams_received}, "
                f"flows seen={self._flows_seen}, eligible LAN-client flows={self._flows_eligible}"
            ),
        )

    async def collect(self) -> list[DeviceTrafficSample]:
        """Return aggregated samples since the previous call and reset the aggregation buckets."""
        if self._parser is None:
            return []
        pending, self._pending = self._pending, {}
        if not pending:
            return []
        stamp = self._clock()
        devices = list(self._devices())
        # -> [octets, Confidence | None]
        totals: dict[tuple[str, TrafficDirection, TrafficReliability], list] = {}

        for (client_ip, direction, reliability), octets in pending.items():
            if octets <= 0:
                continue
            attribution = resolve_device_attribution(devices=devices, ip_address=client_ip)
            if attribution.status is not AttributionStatus.ATTRIBUTED or attribution.device_id is None:
                code = (
                    "attribution_ambiguous"
                    if attribution.status is AttributionStatus.AMBIGUOUS
                    else "attribution_unknown"
                )
                self._attribution_diagnostics.append(
                    IpfixDiagnostic(
                        code=code,
                        detail=(
                            f"{direction.value} traffic for {client_ip} ({octets} bytes) was not "
                            f"attributed: {attribution.detail}"
                        ),
                    )
                )
                continue
            key = (attribution.device_id, direction, reliability)
            if key not in totals:
                totals[key] = [0, attribution.confidence]
            totals[key][0] += octets
            if _CONFIDENCE_RANK[attribution.confidence] > _CONFIDENCE_RANK[totals[key][1]]:
                totals[key][1] = attribution.confidence

        return [
            DeviceTrafficSample(
                device_id=device_id,
                source=DeviceTrafficSource.IPFIX,
                attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
                direction=direction,
                bytes=int(octets),
                timestamp=stamp,
                reliability=reliability,
                confidence=confidence,
                coverage=TrafficCoverage.UNKNOWN,  # completeness cannot be established here
                adapter=self.name,
            )
            for (device_id, direction, reliability), (octets, confidence) in sorted(
                totals.items(), key=lambda item: (item[0][0], item[0][1].value, item[0][2].value)
            )
            if octets > 0
        ]

    # -- datagram intake (receiver callback and offline test entry point) --

    def feed(
        self, data: bytes, *, address: str, port: int, now: datetime | None = None
    ) -> DatagramResult:
        """Decode one raw datagram and aggregate its eligible flows.

        This is the channel the UDP receiver uses, and the way tests (or other transports
        such as TCP/SCTP in the future) can feed datagrams without a socket. Malformed input
        is rejected as a diagnostic, never raised.
        """
        if self._parser is None:
            raise IpfixAdapterNotConfigured("IPFIX adapter is not configured")
        stamp = now if now is not None else self._clock()
        if self._allowed_exporters:
            # Optional source-address filter for UDP: reject before the parser mutates any
            # exporter/template/sequence state. This is a filter, not authentication.
            try:
                source_address = ipaddress.ip_address(address)
            except ValueError:
                source_address = None
            if source_address not in self._allowed_exporters:
                detail = (
                    f"datagram from exporter {address}:{port} rejected: source address is not "
                    "in HOMENET_IPFIX_ALLOWED_EXPORTERS"
                )
                diagnostic = IpfixDiagnostic(code="exporter_not_allowed", detail=detail)
                self._attribution_diagnostics.append(diagnostic)
                self._ignore("exporter_not_allowed")
                return DatagramResult(accepted=False, diagnostics=(diagnostic,))
        result = self._parser.handle_datagram(data, address=address, port=port, now=stamp)
        for record in result.records:
            self._handle_record(record)
        return result

    def _on_datagram(self, data: bytes, host: str, port: int) -> None:
        self.feed(data, address=host, port=port)

    def _handle_record(self, record: FlowRecord) -> None:
        self._flows_seen += 1
        if not record.octets:
            self._ignore("missing_octets")
            return
        if record.source_ipv4 is None or record.destination_ipv4 is None:
            has_ipv6 = record.source_ipv6 is not None or record.destination_ipv6 is not None
            self._ignore("ipv6" if has_ipv6 else "missing_address")
            return
        source = ipaddress.IPv4Address(record.source_ipv4)
        destination = ipaddress.IPv4Address(record.destination_ipv4)
        if self._is_non_client_address(source) or self._is_non_client_address(destination):
            self._ignore("non_client_address")
            return
        source_local = self._is_local(source)
        destination_local = self._is_local(destination)
        if source_local and destination_local:
            self._ignore("lan_local")
            return
        if source_local:
            client, direction = source, TrafficDirection.UPLOAD
        elif destination_local:
            client, direction = destination, TrafficDirection.DOWNLOAD
        else:
            # Neither endpoint is in a local subnet: e.g. WAN-only export after NAT.
            self._ignore("no_local_endpoint")
            return
        if client in self._router_addresses:
            self._ignore("router_originated")
            return

        client_text = str(client)
        if client_text not in self._eligible_client_ips and len(self._eligible_client_ips) >= _MAX_TRACKED_CLIENT_IPS:
            self._ignore("tracking_limit")
            return
        reliability = _RELIABILITY_BY_SAMPLING[record.sampling]
        self._observed_reliabilities.add(reliability)
        self._flows_eligible += 1
        self._eligible_client_ips.add(client_text)
        key = (client_text, direction, reliability)
        self._pending[key] = self._pending.get(key, 0) + record.octets

    def _has_attributable_lan_flow(self, devices: Sequence[Device]) -> bool:
        """True when some observed LAN-side client IP resolves to an inventory device now."""
        for client_ip in self._eligible_client_ips:
            attribution = resolve_device_attribution(devices=devices, ip_address=client_ip)
            if attribution.status is AttributionStatus.ATTRIBUTED:
                return True
        return False

    def _ignore(self, reason: str) -> None:
        self._ignored_flows[reason] = self._ignored_flows.get(reason, 0) + 1

    def _is_non_client_address(self, address: IPv4Address) -> bool:
        if (
            address.is_multicast
            or address.is_unspecified
            or address == _LIMITED_BROADCAST
            or address in self._subnet_edge_addresses
        ):
            return True
        return False

    def _is_local(self, address: IPv4Address) -> bool:
        return any(address in network for network in self._local_networks)


__all__ = [
    "ExporterKey",
    "IpfixAdapterConfig",
    "IpfixAdapterNotConfigured",
    "IpfixTrafficAdapter",
]

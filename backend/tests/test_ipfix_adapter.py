"""IPFIX per-device traffic adapter tests: synthetic datagrams, no router or external network."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.adapters.base import MeasurementScope
from app.adapters.flow.ipfix import DatagramResult, ExporterKey, SamplingEvidence
from app.adapters.flow.ipfix_adapter import (
    IpfixAdapterConfig,
    IpfixAdapterNotConfigured,
    IpfixTrafficAdapter,
)
from app.adapters.flow.receiver import IpfixReceiverError, IpfixUdpReceiver
from app.adapters.per_device_traffic import PerDeviceTrafficAdapter, advertised_capabilities
from app.core.device_traffic import (
    AttributionBasis,
    DeviceIdentityBasis,
    DeviceTrafficSample,
    DeviceTrafficSource,
    TrafficCoverage,
    TrafficDirection,
    TrafficReliability,
)
from app.core.devices import (
    Confidence,
    Device,
    DeviceObservation,
    DeviceSource,
    merge_observations,
)
from tests import ipfix_builder as b

NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
MAC_A = "a8:bb:cc:dd:ee:01"
MAC_B = "a8:bb:cc:dd:ee:02"
DEVICE_A = f"mac:{MAC_A}"
DEVICE_B = f"mac:{MAC_B}"
LAN = "192.168.1.0/24"
EXPORTER = "192.0.2.10"
EXPORTER_PORT = 4739
# octetDeltaCount(8), sourceIPv4Address, destinationIPv4Address
FLOW_FIELDS = [(1, 8), (8, 4), (12, 4)]


# --- helpers ---------------------------------------------------------------


def _inventory(*pairs: tuple[str, str]) -> list[Device]:
    observations = [
        DeviceObservation(
            source=DeviceSource.ARP_CACHE,
            ip_address=ip,
            mac_address=mac,
            confidence=Confidence.HIGH,
            observed_at=NOW,
            entry_type="dynamic",
        )
        for ip, mac in pairs
    ]
    devices, _ = merge_observations(observations, discovery_timestamp=NOW)
    return devices


def _config(**overrides) -> IpfixAdapterConfig:
    values = {
        "bind_host": "127.0.0.1",
        "bind_port": 4739,
        "local_subnets": [LAN],
        "router_addresses": ["192.168.1.1"],
        "collection_interval_seconds": 60.0,
    }
    values.update(overrides)
    return IpfixAdapterConfig(**values)


class _Clock:
    def __init__(self, moment: datetime = NOW) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment


def _adapter(devices: list[Device] | None = None, *, config=None, clock=None) -> IpfixTrafficAdapter:
    inventory = _inventory(("192.168.1.10", MAC_A)) if devices is None else devices
    return IpfixTrafficAdapter(
        config or _config(), devices=lambda: inventory, clock=clock or _Clock()
    )


def _rec(octets: int, src: str, dst: str, width: int = 8) -> bytes:
    return b.record(b.uint(octets, width), b.ipv4(src), b.ipv4(dst))


class _FlowFeeder:
    """Sends sequential synthetic IPFIX messages (template + Data Set) for one exporter."""

    def __init__(
        self,
        adapter: IpfixTrafficAdapter,
        *,
        address: str = EXPORTER,
        port: int = EXPORTER_PORT,
        template_id: int = 256,
        fields=None,
        observation_domain_id: int = 0,
    ) -> None:
        self.adapter = adapter
        self.address = address
        self.port = port
        self.template_id = template_id
        self.fields = list(fields or FLOW_FIELDS)
        self.observation_domain_id = observation_domain_id
        self.sequence_number = 0
        self.export_time = b.DEFAULT_EXPORT_TIME

    def send(self, *records: bytes, now: datetime = NOW) -> DatagramResult:
        self.export_time += 1
        datagram = b.message(
            b.template_set(self.template_id, self.fields),
            b.data_set(self.template_id, *records),
            sequence_number=self.sequence_number,
            observation_domain_id=self.observation_domain_id,
            export_time=self.export_time,
        )
        self.sequence_number = (self.sequence_number + len(records)) & 0xFFFFFFFF
        return self.adapter.feed(datagram, address=self.address, port=self.port, now=now)


def _by_key(samples: list[DeviceTrafficSample]) -> dict[tuple[str, TrafficDirection], DeviceTrafficSample]:
    return {(sample.device_id, sample.direction): sample for sample in samples}


# --- configuration and capabilities ---------------------------------------


async def test_unconfigured_adapter_is_unavailable_and_refuses_operations():
    adapter = IpfixTrafficAdapter()

    assert isinstance(adapter, PerDeviceTrafficAdapter)
    assert adapter.configured is False
    assert adapter.collection_interval_seconds is None

    capabilities = await adapter.capabilities()
    assert capabilities.adapter == "ipfix-flow-receiver"
    assert capabilities.per_device_traffic is False
    assert capabilities.configured is False
    assert capabilities.supported_sources == []
    assert capabilities.identity_basis is None

    assert (await advertised_capabilities(adapter)).per_device_traffic is False
    health = await adapter.health_check()
    assert health.healthy is False
    assert "not configured" in health.detail
    assert await adapter.collect() == []

    with pytest.raises(IpfixAdapterNotConfigured):
        await adapter.start()
    with pytest.raises(IpfixAdapterNotConfigured):
        adapter.feed(b.message(), address=EXPORTER, port=EXPORTER_PORT, now=NOW)


def test_security_sensitive_configuration_has_no_defaults():
    fields = IpfixAdapterConfig.model_fields
    assert fields["bind_host"].is_required()
    assert fields["bind_port"].is_required()
    assert fields["local_subnets"].is_required()
    assert fields["collection_interval_seconds"].is_required()
    assert fields["router_addresses"].default_factory is list  # optional, empty by default
    bare = IpfixAdapterConfig(
        bind_host="127.0.0.1", bind_port=4739, local_subnets=[LAN], collection_interval_seconds=60
    )
    assert bare.router_addresses == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"local_subnets": []},  # no LAN subnets: nothing could be classified
        {"local_subnets": ["2001:db8::/32"]},  # IPv6 subnets are not supported in this step
        {"local_subnets": ["not-a-subnet"]},
        {"bind_host": ""},
        {"bind_host": "   "},
        {"bind_port": -1},
        {"bind_port": 65536},
        {"collection_interval_seconds": 0},
        {"collection_interval_seconds": -5},
        {"router_addresses": ["not-an-ip"]},
        {"max_exporters": 0},
        {"template_lifetime_seconds": 0},
    ],
)
def test_configuration_validation_rejects_bad_values(overrides):
    with pytest.raises(ValidationError):
        _config(**overrides)


def test_configuration_accepts_documented_values():
    config = IpfixAdapterConfig(
        bind_host=" 127.0.0.1 ",
        bind_port=0,  # ephemeral port
        local_subnets=["192.168.1.0/24", "10.0.0.0/8"],
        router_addresses=["192.168.1.1"],
        collection_interval_seconds=30,
    )

    assert config.bind_host == "127.0.0.1"
    assert [str(network) for network in config.local_subnets] == ["192.168.1.0/24", "10.0.0.0/8"]
    assert [str(address) for address in config.router_addresses] == ["192.168.1.1"]
    assert config.collection_interval_seconds == 30.0


def test_collection_interval_is_exposed_from_configuration():
    adapter = _adapter(config=_config(collection_interval_seconds=15.0))
    assert adapter.collection_interval_seconds == 15.0


async def test_healthy_socket_without_exporter_evidence_does_not_advertise_per_device_traffic():
    adapter = _adapter(config=_config(bind_port=0))
    await adapter.start()
    try:
        health = await adapter.health_check()
        assert health.healthy is True
        assert "listening on 127.0.0.1:" in health.detail

        capabilities = await adapter.capabilities()
        assert capabilities.adapter == "ipfix-flow-receiver"
        assert capabilities.configured is True
        assert capabilities.per_device_traffic is False  # a healthy socket alone is not evidence
        assert capabilities.measurement_scope is MeasurementScope.DEVICE
        assert capabilities.supported_sources == [DeviceTrafficSource.IPFIX]
        assert capabilities.supported_directions == [TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD]
        assert capabilities.reliability_modes == [TrafficReliability.UNKNOWN]
        assert capabilities.separates_lan_local_traffic is True
        assert capabilities.identity_basis is DeviceIdentityBasis.IP

        advertised = await advertised_capabilities(adapter)
        assert advertised.per_device_traffic is False
        assert await adapter.collect() == []
    finally:
        await adapter.stop()


async def test_adapter_with_attributable_lan_flow_advertises_only_supported_capabilities():
    adapter = _adapter(config=_config(bind_port=0))
    await adapter.start()
    try:
        result = _FlowFeeder(adapter).send(_rec(1000, "192.168.1.10", "203.0.113.20"))
        assert result.accepted is True and len(result.records) == 1

        advertised = await advertised_capabilities(adapter)
        assert advertised.configured is True
        assert advertised.per_device_traffic is True
        assert advertised.supported_sources == [DeviceTrafficSource.IPFIX]
        assert advertised.supported_directions == [TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD]
        assert advertised.reliability_modes == [TrafficReliability.UNKNOWN]  # no sampling info: never exact
        assert advertised.separates_lan_local_traffic is True
        assert advertised.identity_basis is DeviceIdentityBasis.IP
        assert advertised.measurement_scope is MeasurementScope.DEVICE

        samples = await adapter.collect()
        assert len(samples) == 1
        assert samples[0].coverage is TrafficCoverage.UNKNOWN  # complete coverage is never claimed
    finally:
        await adapter.stop()


async def test_stopping_the_receiver_revokes_the_advertised_capability():
    adapter = _adapter(config=_config(bind_port=0))
    await adapter.start()
    _FlowFeeder(adapter).send(_rec(1000, "192.168.1.10", "203.0.113.20"))
    assert (await advertised_capabilities(adapter)).per_device_traffic is True

    await adapter.stop()

    assert adapter.receiver.running is False
    health = await adapter.health_check()
    assert health.healthy is False
    assert "not running" in health.detail
    assert (await adapter.capabilities()).per_device_traffic is False
    assert (await advertised_capabilities(adapter)).per_device_traffic is False


async def test_public_wan_only_exporter_never_advertises_per_device_traffic():
    adapter = _adapter(config=_config(bind_port=0))
    await adapter.start()
    try:
        feeder = _FlowFeeder(adapter)
        # Post-NAT export: only the router's public WAN address is visible, never LAN clients.
        feeder.send(_rec(5000, "198.51.100.7", "203.0.113.20"))
        feeder.send(_rec(9000, "203.0.113.20", "198.51.100.7"))

        assert adapter.ignored_flow_counts == {"no_local_endpoint": 2}
        capabilities = await adapter.capabilities()
        assert capabilities.configured is True
        assert capabilities.per_device_traffic is False
        assert (await advertised_capabilities(adapter)).per_device_traffic is False
        assert await adapter.collect() == []
        health = await adapter.health_check()
        assert health.healthy is True  # receiver is fine; the data is simply not attributable
        assert "eligible LAN-client flows=0" in health.detail
    finally:
        await adapter.stop()


async def test_lan_local_only_flows_do_not_advertise_per_device_traffic():
    adapter = _adapter(
        devices=_inventory(("192.168.1.10", MAC_A), ("192.168.1.20", MAC_B)),
        config=_config(bind_port=0),
    )
    await adapter.start()
    try:
        _FlowFeeder(adapter).send(_rec(4000, "192.168.1.10", "192.168.1.20"))
        assert (await adapter.capabilities()).per_device_traffic is False
        assert (await advertised_capabilities(adapter)).per_device_traffic is False
        assert await adapter.collect() == []
    finally:
        await adapter.stop()


# --- flow classification ---------------------------------------------------


async def test_upload_flow_is_attributed_to_the_source_device():
    adapter = _adapter()
    _FlowFeeder(adapter).send(_rec(1000, "192.168.1.10", "203.0.113.20"))

    samples = await adapter.collect()

    assert len(samples) == 1
    sample = samples[0]
    assert sample.device_id == DEVICE_A
    assert sample.source is DeviceTrafficSource.IPFIX
    assert sample.attribution_basis is AttributionBasis.PRE_NAT_LAN_FLOW
    assert sample.direction is TrafficDirection.UPLOAD
    assert sample.bytes == 1000
    assert sample.timestamp == NOW
    assert sample.timestamp.tzinfo is not None
    assert sample.counter_scope is MeasurementScope.DEVICE
    assert sample.reliability is TrafficReliability.UNKNOWN  # no sampling info is not proof of exact
    assert sample.coverage is TrafficCoverage.UNKNOWN
    assert sample.confidence is Confidence.MEDIUM  # IP-snapshot attribution, not MAC evidence
    assert sample.adapter == "ipfix-flow-receiver"
    assert adapter.ignored_flow_counts == {}
    assert adapter.diagnostics == []


async def test_download_flow_is_attributed_to_the_destination_device():
    adapter = _adapter()
    _FlowFeeder(adapter).send(_rec(5000, "203.0.113.20", "192.168.1.10"))

    samples = await adapter.collect()

    assert [(s.device_id, s.direction, s.bytes) for s in samples] == [
        (DEVICE_A, TrafficDirection.DOWNLOAD, 5000)
    ]


async def test_lan_to_lan_traffic_is_excluded_from_internet_usage():
    adapter = _adapter(devices=_inventory(("192.168.1.10", MAC_A), ("192.168.1.20", MAC_B)))
    feeder = _FlowFeeder(adapter)

    feeder.send(_rec(4000, "192.168.1.10", "192.168.1.20"))
    feeder.send(_rec(3000, "192.168.1.20", "192.168.1.10"))

    assert await adapter.collect() == []
    assert adapter.ignored_flow_counts == {"lan_local": 2}


async def test_flow_without_a_local_endpoint_is_unclassifiable_and_ignored():
    adapter = _adapter()
    _FlowFeeder(adapter).send(_rec(700, "203.0.113.5", "198.51.100.20"))

    assert await adapter.collect() == []
    assert adapter.ignored_flow_counts == {"no_local_endpoint": 1}
    assert adapter.diagnostics == []


async def test_multicast_broadcast_and_subnet_edge_addresses_are_excluded():
    adapter = _adapter()
    _FlowFeeder(adapter).send(
        _rec(100, "192.168.1.10", "224.0.0.251"),  # multicast destination
        _rec(100, "192.168.1.10", "255.255.255.255"),  # limited broadcast
        _rec(100, "192.168.1.10", "192.168.1.255"),  # local subnet broadcast
        _rec(100, "192.168.1.0", "203.0.113.20"),  # local subnet network address as source
        _rec(100, "224.0.0.1", "192.168.1.10"),  # multicast source
        _rec(100, "0.0.0.0", "203.0.113.20"),  # unspecified source
    )

    assert await adapter.collect() == []
    assert adapter.ignored_flow_counts == {"non_client_address": 6}


async def test_router_originated_traffic_is_excluded_when_router_addresses_are_configured():
    adapter = _adapter()  # router_addresses = ["192.168.1.1"]
    _FlowFeeder(adapter).send(
        _rec(500, "192.168.1.1", "203.0.113.20"),  # router as source
        _rec(600, "203.0.113.20", "192.168.1.1"),  # router as destination
    )

    assert await adapter.collect() == []
    assert adapter.ignored_flow_counts == {"router_originated": 2}


async def test_ipv6_flows_are_ignored_explicitly():
    adapter = _adapter()
    feeder = _FlowFeeder(adapter, fields=[(1, 8), (27, 16), (28, 16)])
    feeder.send(b.record(b.uint(900, 8), b.ipv6("2001:db8::1"), b.ipv6("2001:db8::2")))

    assert await adapter.collect() == []
    assert adapter.ignored_flow_counts == {"ipv6": 1}


async def test_flows_without_usable_octet_counts_are_ignored():
    adapter = _adapter()
    no_counter = _FlowFeeder(adapter, fields=[(8, 4), (12, 4)], template_id=257)
    no_counter.send(b.record(b.ipv4("192.168.1.10"), b.ipv4("203.0.113.20")))
    zero_bytes = _FlowFeeder(adapter)
    zero_bytes.send(_rec(0, "192.168.1.10", "203.0.113.20"))

    assert await adapter.collect() == []
    assert adapter.ignored_flow_counts == {"missing_octets": 2}


# --- attribution -----------------------------------------------------------


async def test_unknown_client_ip_is_not_attributed_and_kept_as_diagnostic():
    adapter = _adapter()  # inventory knows only 192.168.1.10
    _FlowFeeder(adapter).send(_rec(1500, "192.168.1.99", "203.0.113.20"))

    samples = await adapter.collect()

    assert samples == []
    attribution = [d for d in adapter.diagnostics if d.code.startswith("attribution_")]
    assert [d.code for d in attribution] == ["attribution_unknown"]
    assert "192.168.1.99" in attribution[0].detail
    assert "1500" in attribution[0].detail
    assert "does not map to any inventory device" in attribution[0].detail
    assert adapter.ignored_flow_counts == {}  # it was a valid LAN-client flow, just unattributable


async def test_ambiguous_inventory_ip_is_never_attributed_to_a_device():
    # Conflicting inventory snapshot: the same IP is claimed by two MACs.
    devices = _inventory(("192.168.1.10", MAC_A), ("192.168.1.10", MAC_B))
    adapter = _adapter(devices=devices)
    _FlowFeeder(adapter).send(_rec(700, "192.168.1.10", "203.0.113.20"))

    samples = await adapter.collect()

    assert samples == []  # never assigned to DEVICE_A or DEVICE_B
    attribution = [d for d in adapter.diagnostics if d.code.startswith("attribution_")]
    assert [d.code for d in attribution] == ["attribution_ambiguous"]
    assert "not assigned" in attribution[0].detail
    assert "192.168.1.10" in attribution[0].detail


async def test_flows_without_inventory_are_unattributed_and_do_not_advertise_capability():
    inventory: list[Device] = []
    adapter = IpfixTrafficAdapter(_config(bind_port=0), devices=lambda: inventory, clock=_Clock())
    await adapter.start()
    try:
        _FlowFeeder(adapter).send(_rec(1000, "192.168.1.10", "203.0.113.20"))

        capabilities = await adapter.capabilities()
        assert capabilities.configured is True
        assert capabilities.per_device_traffic is False  # nothing can be attributed yet
        assert await adapter.collect() == []
        assert [d.code for d in adapter.diagnostics if d.code.startswith("attribution_")] == [
            "attribution_unknown"
        ]

        # Once the inventory learns the device, new flows are attributed and the capability
        # reflects the now-attributable LAN evidence.
        inventory.extend(_inventory(("192.168.1.10", MAC_A)))
        assert (await adapter.capabilities()).per_device_traffic is True
        _FlowFeeder(adapter, template_id=257, observation_domain_id=1).send(
            _rec(2500, "192.168.1.10", "203.0.113.20")
        )
        samples = await adapter.collect()
        assert [(s.device_id, s.direction, s.bytes) for s in samples] == [
            (DEVICE_A, TrafficDirection.UPLOAD, 2500)
        ]
    finally:
        await adapter.stop()


# --- aggregation -----------------------------------------------------------


async def test_multiple_flows_for_one_device_aggregate_per_direction():
    adapter = _adapter()
    feeder = _FlowFeeder(adapter)
    feeder.send(_rec(1000, "192.168.1.10", "203.0.113.20"))
    feeder.send(_rec(500, "192.168.1.10", "203.0.113.21"))
    feeder.send(_rec(3000, "203.0.113.21", "192.168.1.10"))

    samples = await adapter.collect()

    by_key = _by_key(samples)
    assert set(by_key) == {(DEVICE_A, TrafficDirection.UPLOAD), (DEVICE_A, TrafficDirection.DOWNLOAD)}
    assert by_key[(DEVICE_A, TrafficDirection.UPLOAD)].bytes == 1500
    assert by_key[(DEVICE_A, TrafficDirection.DOWNLOAD)].bytes == 3000
    assert all(s.timestamp == NOW for s in samples)
    assert all(s.coverage is TrafficCoverage.UNKNOWN for s in samples)


async def test_multiple_devices_produce_separate_samples():
    adapter = _adapter(devices=_inventory(("192.168.1.10", MAC_A), ("192.168.1.20", MAC_B)))
    feeder = _FlowFeeder(adapter)
    feeder.send(_rec(100, "192.168.1.10", "203.0.113.20"))
    feeder.send(_rec(200, "203.0.113.20", "192.168.1.20"))
    feeder.send(_rec(300, "192.168.1.20", "203.0.113.21"))

    samples = await adapter.collect()

    assert [(s.device_id, s.direction, s.bytes) for s in samples] == [
        (DEVICE_A, TrafficDirection.UPLOAD, 100),
        (DEVICE_B, TrafficDirection.DOWNLOAD, 200),
        (DEVICE_B, TrafficDirection.UPLOAD, 300),
    ]


async def test_multiple_ip_addresses_of_one_device_are_summed():
    adapter = _adapter(
        devices=_inventory(("192.168.1.10", MAC_A), ("192.168.1.11", MAC_A))
    )
    feeder = _FlowFeeder(adapter)
    feeder.send(_rec(100, "192.168.1.10", "203.0.113.20"))
    feeder.send(_rec(250, "192.168.1.11", "203.0.113.20"))

    samples = await adapter.collect()

    assert [(s.device_id, s.direction, s.bytes) for s in samples] == [
        (DEVICE_A, TrafficDirection.UPLOAD, 350)
    ]
    assert samples[0].confidence is Confidence.MEDIUM


async def test_collect_drains_buckets_and_respects_interval_boundaries():
    clock = _Clock(NOW)
    adapter = _adapter(clock=clock)
    feeder = _FlowFeeder(adapter)

    feeder.send(_rec(1000, "192.168.1.10", "203.0.113.20"), now=NOW)
    clock.moment = NOW + timedelta(seconds=30)
    first = await adapter.collect()
    assert [(s.direction, s.bytes, s.timestamp) for s in first] == [
        (TrafficDirection.UPLOAD, 1000, NOW + timedelta(seconds=30))
    ]

    # Nothing new arrived in the next interval.
    clock.moment = NOW + timedelta(seconds=60)
    assert await adapter.collect() == []

    # The next interval only reports its own flows, timestamped at its collection time.
    clock.moment = NOW + timedelta(seconds=90)
    feeder.send(_rec(250, "192.168.1.10", "203.0.113.20"), now=clock.moment)
    second = await adapter.collect()
    assert [(s.direction, s.bytes, s.timestamp) for s in second] == [
        (TrafficDirection.UPLOAD, 250, NOW + timedelta(seconds=90))
    ]
    assert await adapter.collect() == []


async def test_duplicate_datagram_is_counted_once_but_repeated_export_is_counted_again():
    adapter = _adapter()
    datagram = b.message(
        b.template_set(256, FLOW_FIELDS),
        b.data_set(256, _rec(1000, "192.168.1.10", "203.0.113.20")),
        sequence_number=0,
    )

    first = adapter.feed(datagram, address=EXPORTER, port=EXPORTER_PORT, now=NOW)
    duplicate = adapter.feed(datagram, address=EXPORTER, port=EXPORTER_PORT, now=NOW)

    assert first.accepted is True and len(first.records) == 1
    assert duplicate.accepted is False and duplicate.records == ()
    assert [d.code for d in duplicate.diagnostics] == ["duplicate_datagram"]
    samples = await adapter.collect()
    assert [(s.direction, s.bytes) for s in samples] == [(TrafficDirection.UPLOAD, 1000)]

    # An exact duplicate is ignored, but a repeated flow export with a new sequence number is
    # treated as new data (documented limitation: repeated exports are not de-duplicated).
    repeated = b.message(
        b.data_set(256, _rec(1000, "192.168.1.10", "203.0.113.20")),
        sequence_number=1,
        export_time=b.DEFAULT_EXPORT_TIME + 1,
    )
    third = adapter.feed(repeated, address=EXPORTER, port=EXPORTER_PORT, now=NOW)
    assert third.diagnostics == () and len(third.records) == 1
    samples = await adapter.collect()
    assert [(s.direction, s.bytes) for s in samples] == [(TrafficDirection.UPLOAD, 1000)]


async def test_delta_and_total_counters_are_never_added_together():
    adapter = _adapter()
    fields = [(1, 8), (85, 8), (8, 4), (12, 4)]  # octetDeltaCount, octetTotalCount, src, dst
    feeder = _FlowFeeder(adapter, fields=fields)
    result = feeder.send(
        b.record(
            b.uint(400, 8),
            b.uint(100_000, 8),
            b.ipv4("192.168.1.10"),
            b.ipv4("203.0.113.20"),
        )
    )

    record = result.records[0]
    assert (record.octets, record.octets_counter) == (400, "octetDeltaCount")
    samples = await adapter.collect()
    assert [(s.direction, s.bytes) for s in samples] == [(TrafficDirection.UPLOAD, 400)]  # not 100400


async def test_total_counter_is_used_only_when_no_delta_counter_is_present():
    adapter = _adapter()
    feeder = _FlowFeeder(adapter, fields=[(85, 8), (8, 4), (12, 4)])  # octetTotalCount only
    result = feeder.send(
        b.record(b.uint(700, 8), b.ipv4("192.168.1.10"), b.ipv4("203.0.113.20"))
    )

    record = result.records[0]
    assert (record.octets, record.octets_counter) == (700, "octetTotalCount")
    samples = await adapter.collect()
    assert [(s.direction, s.bytes) for s in samples] == [(TrafficDirection.UPLOAD, 700)]


async def test_repeated_counter_information_element_is_not_summed():
    adapter = _adapter()
    # Two octetDeltaCount occurrences in one template: the first occurrence wins.
    feeder = _FlowFeeder(adapter, fields=[(1, 8), (1, 8), (8, 4), (12, 4)])
    result = feeder.send(
        b.record(
            b.uint(100, 8),
            b.uint(999, 8),
            b.ipv4("192.168.1.10"),
            b.ipv4("203.0.113.20"),
        )
    )

    assert result.records[0].octets == 100
    samples = await adapter.collect()
    assert [(s.direction, s.bytes) for s in samples] == [(TrafficDirection.UPLOAD, 100)]


async def test_sample_json_representation():
    adapter = _adapter()
    _FlowFeeder(adapter).send(_rec(1048576, "192.168.1.10", "203.0.113.20"))

    samples = await adapter.collect()

    payload = json.loads(samples[0].model_dump_json())
    assert payload == {
        "device_id": DEVICE_A,
        "source": "ipfix",
        "attribution_basis": "pre_nat_lan_flow",
        "direction": "upload",
        "bytes": 1048576,
        "timestamp": "2026-01-01T12:00:00Z",
        "counter_scope": "device",
        "reliability": "unknown",
        "confidence": "medium",
        "coverage": "unknown",
        "adapter": "ipfix-flow-receiver",
    }
    assert DeviceTrafficSample.model_validate(payload) == samples[0]


# --- receiver and robustness ----------------------------------------------


def test_receiver_feed_without_a_socket_counts_and_guards_everything():
    received: list[tuple[bytes, str, int]] = []

    def handler(data: bytes, host: str, port: int) -> None:
        received.append((data, host, port))

    receiver = IpfixUdpReceiver(host="127.0.0.1", port=4739, handler=handler, max_datagram_bytes=32)
    assert receiver.running is False
    assert receiver.local_address is None

    receiver.feed(b"short", host="192.0.2.10", port=4739)
    receiver.feed(b"x" * 33, host="192.0.2.10", port=4739)  # oversized: dropped before the handler

    assert received == [(b"short", "192.0.2.10", 4739)]
    assert receiver.datagrams_received == 2
    assert receiver.datagrams_dropped_oversized == 1
    assert receiver.handler_errors == 0

    def broken(data: bytes, host: str, port: int) -> None:
        raise RuntimeError("handler bug")

    failing = IpfixUdpReceiver(host="127.0.0.1", port=4739, handler=broken)
    failing.feed(b"anything", host="192.0.2.10", port=4739)  # must not raise
    assert failing.handler_errors == 1
    assert failing.datagrams_received == 1


def test_receiver_validates_constructor_arguments():
    with pytest.raises(ValueError):
        IpfixUdpReceiver(host="", port=4739, handler=lambda data, host, port: None)
    with pytest.raises(ValueError):
        IpfixUdpReceiver(host="127.0.0.1", port=70000, handler=lambda data, host, port: None)
    with pytest.raises(ValueError):
        IpfixUdpReceiver(host="127.0.0.1", port=4739, handler=lambda data, host, port: None, max_datagram_bytes=0)


@pytest.mark.parametrize(
    "garbage",
    [
        b"",
        b"\x00" * 5,
        b"\xff" * 64,
        b"\x00\x0a\x00\x20" + b"\x00" * 12,  # declares more bytes than it has
        b"\x00\x0a\x00\x10" + b"\x00" * 12,  # valid header, no sets (accepted, no records)
    ],
)
async def test_malformed_datagrams_never_raise_and_do_not_break_later_flows(garbage):
    adapter = _adapter()

    result = adapter.feed(garbage, address=EXPORTER, port=EXPORTER_PORT, now=NOW)

    assert isinstance(result, DatagramResult)
    assert result.records == ()
    if garbage == b"\x00\x0a\x00\x10" + b"\x00" * 12:
        assert result.accepted is True  # a header-only message has zero sets
    else:
        assert result.accepted is False
        assert result.diagnostics

    feeder = _FlowFeeder(adapter)
    feeder.send(_rec(1000, "192.168.1.10", "203.0.113.20"))
    samples = await adapter.collect()
    assert [(s.direction, s.bytes) for s in samples] == [(TrafficDirection.UPLOAD, 1000)]


async def test_adapter_diagnostics_include_protocol_and_attribution_diagnostics():
    adapter = _adapter()
    adapter.feed(b"\x00" * 4, address=EXPORTER, port=EXPORTER_PORT, now=NOW)  # truncated header
    _FlowFeeder(adapter).send(_rec(300, "192.168.1.99", "203.0.113.20"))  # unknown client
    await adapter.collect()

    codes = [d.code for d in adapter.diagnostics]
    assert codes == ["truncated_header", "attribution_unknown"]
    assert adapter.parser.diagnostics[0].code == "truncated_header"


async def test_udp_receiver_loopback_round_trip():
    adapter = _adapter(config=_config(bind_port=0))
    try:
        await adapter.start()
    except IpfixReceiverError as exc:  # pragma: no cover - depends on the test host
        pytest.skip(f"UDP sockets unavailable: {exc}")
    try:
        host, port = adapter.receiver.local_address
        loop = asyncio.get_running_loop()
        transport, _protocol = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, remote_addr=(host, port)
        )
        try:
            datagram = b.message(
                b.template_set(256, FLOW_FIELDS),
                b.data_set(256, _rec(2048, "192.168.1.10", "203.0.113.20")),
            )
            transport.sendto(datagram)
            for _ in range(200):
                if adapter.receiver.datagrams_received:
                    break
                await asyncio.sleep(0.01)
            assert adapter.receiver.datagrams_received == 1
        finally:
            transport.close()

        samples = await adapter.collect()
        assert [(s.device_id, s.direction, s.bytes) for s in samples] == [
            (DEVICE_A, TrafficDirection.UPLOAD, 2048)
        ]
        assert samples[0].timestamp.tzinfo is not None
        assert samples[0].coverage is TrafficCoverage.UNKNOWN
        assert adapter.receiver.handler_errors == 0
        assert (await adapter.health_check()).healthy is True
        assert (await advertised_capabilities(adapter)).per_device_traffic is True
    finally:
        await adapter.stop()

    assert adapter.receiver.running is False
    assert (await adapter.health_check()).healthy is False
    assert (await advertised_capabilities(adapter)).per_device_traffic is False


# --- sampling reliability and biflow safety ---------------------------------

SAMPLING_OPTIONS_ID = 300
METERING_OPTIONS_FIELDS = [(143, 4), (304, 2), (305, 4), (306, 4)]  # scope: meteringProcessId
BIFLOW_FIELDS = [
    (1, 8),
    (8, 4),
    (12, 4),
    (1, 8, 29305),  # RFC 5103 reverse octet counter
    (8, 4, 29305),
    (12, 4, 29305),
]


def _flow_record_with(octets: int, src: str, dst: str, *extra: bytes) -> bytes:
    return b.record(b.uint(octets, 8), b.ipv4(src), b.ipv4(dst), *extra)


async def test_sampled_flow_reports_sampled_reliability_and_never_exact():
    adapter = _adapter()
    feeder = _FlowFeeder(adapter, fields=[(1, 8), (8, 4), (12, 4), (34, 4)])
    feeder.send(_flow_record_with(1000, "192.168.1.10", "203.0.113.20", b.uint(10, 4)))

    capabilities = await adapter.capabilities()
    assert capabilities.reliability_modes == [TrafficReliability.SAMPLED]

    samples = await adapter.collect()
    assert [(s.device_id, s.direction, s.bytes, s.reliability) for s in samples] == [
        (DEVICE_A, TrafficDirection.UPLOAD, 1000, TrafficReliability.SAMPLED)
    ]
    assert samples[0].reliability is not TrafficReliability.EXACT
    assert samples[0].coverage is TrafficCoverage.UNKNOWN
    assert (await advertised_capabilities(adapter)).reliability_modes == [TrafficReliability.SAMPLED]


async def test_explicit_unsampled_evidence_is_the_only_path_to_exact_reliability():
    adapter = _adapter()
    # PSAMP selectorAlgorithm=1, interval=1, space=0: every packet is sampled, nothing skipped.
    unsampled = _FlowFeeder(
        adapter,
        template_id=256,
        fields=[(1, 8), (8, 4), (12, 4), (304, 2), (305, 4), (306, 4)],
    )
    result = unsampled.send(
        _flow_record_with(
            500,
            "192.168.1.10",
            "203.0.113.20",
            b.uint(1, 2),
            b.uint(1, 4),
            b.uint(0, 4),
        )
    )
    assert result.records[0].sampling is SamplingEvidence.UNSAMPLED
    samples = await adapter.collect()
    assert [(s.bytes, s.reliability) for s in samples] == [(500, TrafficReliability.EXACT)]
    assert (await adapter.capabilities()).reliability_modes == [TrafficReliability.EXACT]

    # Without explicit unsampled evidence a plain flow stays unknown, never exact.
    plain = _FlowFeeder(adapter, template_id=257, port=EXPORTER_PORT + 1)
    plain.send(_flow_record_with(700, "192.168.1.10", "203.0.113.20"))
    samples = await adapter.collect()
    assert [(s.bytes, s.reliability) for s in samples] == [(700, TrafficReliability.UNKNOWN)]
    assert (await adapter.capabilities()).reliability_modes == [
        TrafficReliability.EXACT,
        TrafficReliability.UNKNOWN,
    ]


async def test_reliability_buckets_are_never_mixed_in_one_sample():
    adapter = _adapter()
    sampled = _FlowFeeder(adapter, template_id=256, fields=[(1, 8), (8, 4), (12, 4), (35, 1)])
    sampled.send(_flow_record_with(100, "192.168.1.10", "203.0.113.20", b.uint(1, 1)))
    exact = _FlowFeeder(
        adapter, template_id=257, port=EXPORTER_PORT + 1, fields=[(1, 8), (8, 4), (12, 4), (34, 4)]
    )
    exact.send(_flow_record_with(200, "192.168.1.10", "203.0.113.20", b.uint(1, 4)))
    unknown = _FlowFeeder(adapter, template_id=258, port=EXPORTER_PORT + 2)
    unknown.send(_flow_record_with(300, "192.168.1.10", "203.0.113.20"))

    samples = await adapter.collect()
    assert [(s.direction, s.bytes, s.reliability) for s in samples] == [
        (TrafficDirection.UPLOAD, 200, TrafficReliability.EXACT),
        (TrafficDirection.UPLOAD, 100, TrafficReliability.SAMPLED),
        (TrafficDirection.UPLOAD, 300, TrafficReliability.UNKNOWN),
    ]
    assert (await adapter.capabilities()).reliability_modes == [
        TrafficReliability.EXACT,
        TrafficReliability.SAMPLED,
        TrafficReliability.UNKNOWN,
    ]


async def test_options_sampling_marks_domain_flows_sampled_without_affecting_other_exporters():
    adapter = _adapter()
    first = adapter.feed(
        b.message(
            b.options_template_set(
                SAMPLING_OPTIONS_ID, METERING_OPTIONS_FIELDS, scope_field_count=1
            ),
            b.data_set(
                SAMPLING_OPTIONS_ID,
                b.record(b.uint(1, 4), b.uint(1, 2), b.uint(1, 4), b.uint(5, 4)),
            ),
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record_with(1000, "192.168.1.10", "203.0.113.20")),
            sequence_number=0,
        ),
        address=EXPORTER,
        port=EXPORTER_PORT,
        now=NOW,
    )
    assert [record.sampling for record in first.records] == [SamplingEvidence.SAMPLED]

    second = adapter.feed(
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record_with(500, "192.168.1.10", "203.0.113.20")),
            sequence_number=0,
        ),
        address="192.0.2.11",  # different exporter, same Observation Domain
        port=EXPORTER_PORT,
        now=NOW,
    )
    assert [record.sampling for record in second.records] == [SamplingEvidence.UNKNOWN]

    samples = await adapter.collect()
    assert [(s.bytes, s.reliability) for s in samples] == [
        (1000, TrafficReliability.SAMPLED),
        (500, TrafficReliability.UNKNOWN),
    ]
    assert (await adapter.capabilities()).reliability_modes == [
        TrafficReliability.SAMPLED,
        TrafficReliability.UNKNOWN,
    ]


async def test_biflow_reverse_ie_records_produce_no_device_traffic_and_are_diagnosed():
    adapter = _adapter()
    result = adapter.feed(
        b.message(
            b.template_set(256, BIFLOW_FIELDS),
            b.data_set(
                256,
                b.record(
                    b.uint(1000, 8),  # forward bytes
                    b.ipv4("192.168.1.10"),
                    b.ipv4("203.0.113.20"),
                    b.uint(999_999, 8),  # reverse bytes: must never be counted as forward
                    b.ipv4("203.0.113.20"),
                    b.ipv4("192.168.1.10"),
                ),
            ),
            sequence_number=0,
        ),
        address=EXPORTER,
        port=EXPORTER_PORT,
        now=NOW,
    )

    assert result.accepted is True
    assert result.records == ()
    assert [d.code for d in result.diagnostics] == ["biflow_unsupported"]
    assert await adapter.collect() == []
    assert adapter.ignored_flow_counts == {}
    assert [d.code for d in adapter.diagnostics] == ["biflow_unsupported"]

    capabilities = await adapter.capabilities()
    assert capabilities.per_device_traffic is False
    assert capabilities.reliability_modes == [TrafficReliability.UNKNOWN]
    assert (await advertised_capabilities(adapter)).per_device_traffic is False


async def test_softflowd_compatible_unidirectional_template_still_works():
    adapter = _adapter()
    # Representative unidirectional softflowd IPFIX v10 template: 4-byte reduced-size
    # octet/packet delta counters, IPv4 endpoints, ports, protocol, interfaces, direction,
    # end reason, ipVersion (all other IEs skipped by length without disturbing decoding).
    softflowd_fields = [
        (1, 4),
        (2, 4),
        (8, 4),
        (12, 4),
        (7, 2),
        (11, 2),
        (4, 1),
        (10, 4),
        (14, 4),
        (61, 1),
        (136, 1),
        (60, 1),
    ]
    softflowd_record = b.record(
        b.uint(1500, 4),
        b.uint(5, 4),
        b.ipv4("192.168.1.10"),
        b.ipv4("203.0.113.20"),
        b.uint(54321, 2),
        b.uint(443, 2),
        b.uint(6, 1),
        b.uint(1, 4),
        b.uint(2, 4),
        b.uint(0, 1),
        b.uint(3, 1),
        b.uint(4, 1),
    )
    result = adapter.feed(
        b.message(
            b.template_set(256, softflowd_fields),
            b.data_set(256, softflowd_record),
            sequence_number=0,
        ),
        address=EXPORTER,
        port=EXPORTER_PORT,
        now=NOW,
    )
    record = result.records[0]
    assert result.diagnostics == ()
    assert record.octets == 1500 and record.packets == 5
    assert record.source_port == 54321 and record.destination_port == 443
    assert record.protocol == 6
    assert record.sampling is SamplingEvidence.UNKNOWN
    samples = await adapter.collect()
    assert [(s.direction, s.bytes, s.reliability) for s in samples] == [
        (TrafficDirection.UPLOAD, 1500, TrafficReliability.UNKNOWN)
    ]

    # softflowd unsampled export options (PSAMP selectorAlgorithm=1, interval=1, space=0):
    # explicit evidence that nothing is skipped -> exact.
    options_result = adapter.feed(
        b.message(
            b.options_template_set(
                SAMPLING_OPTIONS_ID, METERING_OPTIONS_FIELDS, scope_field_count=1
            ),
            b.data_set(
                SAMPLING_OPTIONS_ID,
                b.record(b.uint(1, 4), b.uint(1, 2), b.uint(1, 4), b.uint(0, 4)),
            ),
            b.data_set(256, softflowd_record),
            sequence_number=1,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
        address=EXPORTER,
        port=EXPORTER_PORT,
        now=NOW,
    )
    assert options_result.diagnostics == ()
    assert options_result.records[0].sampling is SamplingEvidence.UNSAMPLED
    samples = await adapter.collect()
    assert [(s.direction, s.bytes, s.reliability) for s in samples] == [
        (TrafficDirection.UPLOAD, 1500, TrafficReliability.EXACT)
    ]
    assert adapter.ignored_flow_counts == {}

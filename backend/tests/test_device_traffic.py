"""Tests for the per-device traffic contract, its models and device attribution (synthetic data only)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.adapters.base import AdapterCapabilities, MeasurementScope
from app.adapters.per_device_traffic import (
    AdapterHealth,
    PerDeviceTrafficAdapter,
    PerDeviceTrafficCapabilities,
    advertised_capabilities,
)
from app.adapters.snmp import SnmpCapabilities
from app.core.device_traffic import (
    AttributionBasis,
    AttributionStatus,
    DeviceAttribution,
    DeviceIdentityBasis,
    DeviceTrafficSample,
    DeviceTrafficSource,
    IdentityEvidence,
    TrafficCoverage,
    TrafficDirection,
    TrafficReliability,
    resolve_device_attribution,
)
from app.core.devices import Confidence, Device, DeviceObservation, DeviceSource, merge_observations
from app.schemas.devices import DeviceInventoryResult

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
MAC_A = "a8:bb:cc:dd:ee:01"
MAC_B = "a8:bb:cc:dd:ee:02"
DEVICE_A = f"mac:{MAC_A}"
DEVICE_B = f"mac:{MAC_B}"


# --- helpers ---------------------------------------------------------------


def _sample(**overrides) -> DeviceTrafficSample:
    values = {
        "device_id": DEVICE_A,
        "source": DeviceTrafficSource.OPENWRT_NLBWMON,
        "attribution_basis": AttributionBasis.ROUTER_CONNTRACK,
        "direction": TrafficDirection.DOWNLOAD,
        "bytes": 65536,
        "timestamp": T0,
        "reliability": TrafficReliability.EXACT,
        "confidence": Confidence.HIGH,
        "coverage": TrafficCoverage.COMPLETE,
        "adapter": "openwrt-nlbwmon",
    }
    values.update(overrides)
    return DeviceTrafficSample(**values)


def _observation(ip: str, mac: str) -> DeviceObservation:
    return DeviceObservation(
        source=DeviceSource.ARP_CACHE,
        ip_address=ip,
        mac_address=mac,
        confidence=Confidence.HIGH,
        observed_at=T0,
        entry_type="dynamic",
    )


def _devices(*observations: DeviceObservation) -> list[Device]:
    devices, _ = merge_observations(list(observations), discovery_timestamp=T0)
    return devices


def _one_device() -> list[Device]:
    return _devices(_observation("192.168.1.10", MAC_A), _observation("192.168.1.11", MAC_A))


def _conflicting_devices() -> list[Device]:
    # Same IP claimed by two different MACs: the inventory keeps both devices, flagged ambiguous.
    return _devices(_observation("192.168.1.10", MAC_A), _observation("192.168.1.10", MAC_B))


class _UnconfiguredAdapter:
    """An adapter object that exists, but has no configured/reachable source."""

    name = "flow-receiver"

    async def capabilities(self) -> PerDeviceTrafficCapabilities:
        return PerDeviceTrafficCapabilities(adapter=self.name)

    async def health_check(self) -> AdapterHealth:
        return AdapterHealth(healthy=False, detail="not configured")

    async def collect(self) -> list[DeviceTrafficSample]:
        return []


class _ClaimingAdapter:
    """Claims full capabilities; the health check decides whether they may be advertised."""

    name = "flow-receiver"

    def __init__(self, *, healthy: bool) -> None:
        self._healthy = healthy

    async def capabilities(self) -> PerDeviceTrafficCapabilities:
        return PerDeviceTrafficCapabilities(
            adapter=self.name,
            configured=True,
            per_device_traffic=True,
            supported_sources=[DeviceTrafficSource.IPFIX, DeviceTrafficSource.NETFLOW_V9],
            supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
            reliability_modes=[TrafficReliability.EXACT, TrafficReliability.SAMPLED],
            separates_lan_local_traffic=True,
            identity_basis=DeviceIdentityBasis.IP,
        )

    async def health_check(self) -> AdapterHealth:
        return AdapterHealth(
            healthy=self._healthy, detail=None if self._healthy else "exporter not reachable"
        )

    async def collect(self) -> list[DeviceTrafficSample]:
        return []


# --- DeviceTrafficSample: valid samples ------------------------------------


def test_valid_upload_and_download_samples():
    upload = _sample(direction=TrafficDirection.UPLOAD, bytes=4096)
    download = _sample(direction=TrafficDirection.DOWNLOAD, bytes=65536)

    assert upload.direction is TrafficDirection.UPLOAD
    assert download.direction is TrafficDirection.DOWNLOAD
    assert upload.bytes == 4096
    assert download.bytes == 65536
    assert upload.device_id == DEVICE_A
    assert upload.counter_scope is MeasurementScope.DEVICE
    assert download.counter_scope is MeasurementScope.DEVICE
    assert upload.reliability is TrafficReliability.EXACT
    assert upload.confidence is Confidence.HIGH
    assert upload.coverage is TrafficCoverage.COMPLETE

    assert DeviceTrafficSample.model_validate_json(download.model_dump_json()) == download


def test_sample_json_representation():
    sample = _sample(
        source=DeviceTrafficSource.IPFIX,
        attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
        direction=TrafficDirection.UPLOAD,
        bytes=1048576,
        confidence=Confidence.MEDIUM,
        coverage=TrafficCoverage.PARTIAL,
        adapter="ipfix-flow-receiver",
    )

    payload = json.loads(sample.model_dump_json())

    assert list(payload) == [
        "device_id",
        "source",
        "attribution_basis",
        "direction",
        "bytes",
        "timestamp",
        "counter_scope",
        "reliability",
        "confidence",
        "coverage",
        "adapter",
    ]
    assert payload == {
        "device_id": DEVICE_A,
        "source": "ipfix",
        "attribution_basis": "pre_nat_lan_flow",
        "direction": "upload",
        "bytes": 1048576,
        "timestamp": "2026-01-01T12:00:00Z",
        "counter_scope": "device",
        "reliability": "exact",
        "confidence": "medium",
        "coverage": "partial",
        "adapter": "ipfix-flow-receiver",
    }
    assert DeviceTrafficSample.model_validate(payload) == sample


def test_optional_fields_may_be_omitted():
    minimal = DeviceTrafficSample(
        device_id=DEVICE_A,
        source=DeviceTrafficSource.IPFIX,
        attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
        direction=TrafficDirection.DOWNLOAD,
        bytes=0,
        timestamp=T0,
        reliability=TrafficReliability.EXACT,
    )

    assert minimal.bytes == 0
    assert minimal.counter_scope is MeasurementScope.DEVICE
    assert minimal.confidence is None
    assert minimal.coverage is TrafficCoverage.UNKNOWN  # unstated coverage never claims complete
    assert minimal.adapter is None


def test_timestamp_must_be_timezone_aware():
    with pytest.raises(ValidationError):
        _sample(timestamp=datetime(2026, 1, 1, 12, 0, 0))  # naive datetime object

    with pytest.raises(ValidationError):
        _sample(timestamp="2026-01-01T12:00:00")  # naive ISO string

    assert _sample(timestamp="2026-01-01T12:00:00Z").timestamp == T0


def test_timezone_aware_timestamp_is_preserved_consistently():
    plus_half = timezone(timedelta(hours=3, minutes=30))
    local = _sample(timestamp=datetime(2026, 1, 1, 15, 30, 0, tzinfo=plus_half))

    assert local.timestamp.utcoffset() == timedelta(hours=3, minutes=30)
    assert json.loads(local.model_dump_json())["timestamp"] == "2026-01-01T15:30:00+03:30"
    assert json.loads(_sample().model_dump_json())["timestamp"] == "2026-01-01T12:00:00Z"


# --- DeviceTrafficSample: validation ---------------------------------------


@pytest.mark.parametrize("value", [-1, -1000, -(2**40)])
def test_negative_byte_counts_are_rejected(value):
    with pytest.raises(ValidationError):
        _sample(bytes=value)


@pytest.mark.parametrize("direction", ["sideways", "in", "out", "both", "UPLOAD", "Download"])
def test_invalid_direction_is_rejected(direction):
    with pytest.raises(ValidationError):
        _sample(direction=direction)


@pytest.mark.parametrize(
    "scope", ["interface", "estimated", "unknown", MeasurementScope.INTERFACE, MeasurementScope.ESTIMATED]
)
def test_invalid_scope_is_rejected(scope):
    with pytest.raises(ValidationError):
        _sample(counter_scope=scope)


def test_scope_must_be_device():
    assert _sample().counter_scope is MeasurementScope.DEVICE
    assert _sample(counter_scope="device").counter_scope is MeasurementScope.DEVICE
    assert json.loads(_sample().model_dump_json())["counter_scope"] == "device"


def test_empty_device_id_is_rejected():
    with pytest.raises(ValidationError):
        _sample(device_id="")


@pytest.mark.parametrize("source", ["snmp", "netflow", "conntrack", "unknown"])
def test_invalid_source_is_rejected(source):
    with pytest.raises(ValidationError):
        _sample(source=source)


@pytest.mark.parametrize("basis", ["guess", "arp", "pre_nat", "router"])
def test_invalid_attribution_basis_is_rejected(basis):
    with pytest.raises(ValidationError):
        _sample(attribution_basis=basis)


# --- reliability and coverage are separate axes ----------------------------


def test_sampled_reliability_is_represented_and_never_exact():
    sampled = _sample(
        source=DeviceTrafficSource.SFLOW,
        reliability=TrafficReliability.SAMPLED,
        attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
    )

    payload = json.loads(sampled.model_dump_json())
    assert payload["reliability"] == "sampled"
    assert sampled.reliability is TrafficReliability.SAMPLED
    assert sampled.reliability is not TrafficReliability.EXACT

    exact = _sample(reliability=TrafficReliability.EXACT)
    assert json.loads(exact.model_dump_json())["reliability"] == "exact"

    unknown = _sample(
        reliability=TrafficReliability.UNKNOWN,
        coverage=TrafficCoverage.UNKNOWN,
        attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
    )
    assert json.loads(unknown.model_dump_json())["reliability"] == "unknown"
    assert unknown.reliability is TrafficReliability.UNKNOWN
    assert unknown.reliability is not TrafficReliability.EXACT
    assert unknown.coverage is TrafficCoverage.UNKNOWN


@pytest.mark.parametrize("reliability", ["measured", "estimated", "EXACT", "approximate"])
def test_invalid_reliability_is_rejected(reliability):
    with pytest.raises(ValidationError):
        _sample(reliability=reliability)


def test_incomplete_coverage_is_represented():
    partial = _sample(coverage=TrafficCoverage.PARTIAL)
    complete = _sample(coverage=TrafficCoverage.COMPLETE)

    assert json.loads(partial.model_dump_json())["coverage"] == "partial"
    assert json.loads(complete.model_dump_json())["coverage"] == "complete"
    assert partial.coverage is not TrafficCoverage.COMPLETE
    assert complete.coverage is TrafficCoverage.COMPLETE


@pytest.mark.parametrize("coverage", ["full", "all", "none", "COMPLETE", None])
def test_invalid_coverage_is_rejected(coverage):
    with pytest.raises(ValidationError):
        _sample(coverage=coverage)


def test_reliability_and_coverage_are_independent():
    # An exact counter with incomplete coverage is valid and still not complete usage.
    exact_partial = _sample(reliability=TrafficReliability.EXACT, coverage=TrafficCoverage.PARTIAL)
    payload = json.loads(exact_partial.model_dump_json())
    assert payload["reliability"] == "exact"
    assert payload["coverage"] == "partial"

    # Complete coverage does not turn a sampled estimate into an exact measurement.
    sampled_complete = _sample(
        source=DeviceTrafficSource.SFLOW,
        reliability=TrafficReliability.SAMPLED,
        coverage=TrafficCoverage.COMPLETE,
    )
    payload = json.loads(sampled_complete.model_dump_json())
    assert payload["reliability"] == "sampled"
    assert payload["coverage"] == "complete"

    # Confidence in attribution is a third, independent axis.
    unsure = _sample(reliability=TrafficReliability.EXACT, confidence=Confidence.LOW)
    assert unsure.confidence is Confidence.LOW
    assert unsure.reliability is TrafficReliability.EXACT


# --- attribute resolution --------------------------------------------------


def test_mac_match_attributes_to_inventory_device():
    result = resolve_device_attribution(devices=_one_device(), mac_address="A8-BB-CC-DD-EE-01")

    assert result == DeviceAttribution(
        status=AttributionStatus.ATTRIBUTED,
        device_id=DEVICE_A,
        matched_by=IdentityEvidence.MAC,
        confidence=Confidence.HIGH,
    )


def test_mac_is_authoritative_even_when_the_ip_is_contested():
    result = resolve_device_attribution(
        devices=_conflicting_devices(), mac_address=MAC_A, ip_address="192.168.1.10"
    )

    assert result.status is AttributionStatus.ATTRIBUTED
    assert result.device_id == DEVICE_A
    assert result.matched_by is IdentityEvidence.MAC
    assert result.confidence is Confidence.HIGH
    assert result.ip_address == "192.168.1.10"


def test_ip_match_uses_current_inventory_snapshot_with_medium_confidence():
    devices = _one_device()  # one device with two IPs

    for ip_address in ("192.168.1.10", "192.168.1.11"):
        result = resolve_device_attribution(devices=devices, ip_address=ip_address)

        assert result.status is AttributionStatus.ATTRIBUTED
        assert result.device_id == DEVICE_A
        assert result.matched_by is IdentityEvidence.IP
        assert result.confidence is Confidence.MEDIUM  # weaker than a direct MAC match
        assert result.ip_address == ip_address
        assert result.candidate_device_ids == []
        assert "no timestamped IP ownership history" in result.detail


def test_unknown_device_attribution():
    devices = _one_device()

    # IP that no inventory device currently maps to.
    no_match = resolve_device_attribution(devices=devices, ip_address="192.168.1.99")
    assert no_match.status is AttributionStatus.UNKNOWN
    assert no_match.device_id is None
    assert no_match.matched_by is None
    assert no_match.candidate_device_ids == []
    assert no_match.confidence is None
    assert no_match.ip_address == "192.168.1.99"
    assert "does not map to any inventory device" in no_match.detail
    assert json.loads(no_match.model_dump_json())["device_id"] is None

    # Known MAC that is not in the inventory: never re-interpreted through its IP.
    unknown_mac = resolve_device_attribution(
        devices=devices, mac_address="a8:bb:cc:dd:ee:99", ip_address="192.168.1.10"
    )
    assert unknown_mac.status is AttributionStatus.UNKNOWN
    assert unknown_mac.device_id is None
    assert "not present in the device inventory" in unknown_mac.detail

    # No evidence at all.
    nothing = resolve_device_attribution(devices=devices)
    assert nothing.status is AttributionStatus.UNKNOWN
    assert nothing.device_id is None
    assert "no identity evidence" in nothing.detail

    # Empty inventory.
    empty = resolve_device_attribution(devices=[], ip_address="192.168.1.10")
    assert empty.status is AttributionStatus.UNKNOWN
    assert empty.device_id is None

    # Unusable identity strings.
    bad_ip = resolve_device_attribution(devices=devices, ip_address="not-an-ip")
    assert bad_ip.status is AttributionStatus.UNKNOWN
    assert bad_ip.ip_address is None
    assert "not a usable IPv4 address" in bad_ip.detail

    bad_mac = resolve_device_attribution(devices=devices, mac_address="zz:zz:zz:zz:zz:zz")
    assert bad_mac.status is AttributionStatus.UNKNOWN
    assert bad_mac.device_id is None
    assert "not a usable unicast MAC address" in bad_mac.detail


def test_ambiguous_device_attribution_never_assigns_traffic():
    result = resolve_device_attribution(devices=_conflicting_devices(), ip_address="192.168.1.10")

    assert result.status is AttributionStatus.AMBIGUOUS
    assert result.device_id is None  # traffic is NOT silently assigned to either device
    assert result.matched_by is None
    assert result.candidate_device_ids == sorted([DEVICE_A, DEVICE_B])
    assert result.confidence is Confidence.LOW
    assert result.ip_address == "192.168.1.10"
    assert "traffic is not assigned" in result.detail
    assert json.loads(result.model_dump_json())["device_id"] is None


def test_attribution_model_rejects_inconsistent_states():
    with pytest.raises(ValidationError):  # attributed without a device
        DeviceAttribution(status=AttributionStatus.ATTRIBUTED, matched_by=IdentityEvidence.MAC)
    with pytest.raises(ValidationError):  # attributed without evidence
        DeviceAttribution(status=AttributionStatus.ATTRIBUTED, device_id=DEVICE_A)
    with pytest.raises(ValidationError):  # attributed listing candidates
        DeviceAttribution(
            status=AttributionStatus.ATTRIBUTED,
            device_id=DEVICE_A,
            matched_by=IdentityEvidence.MAC,
            candidate_device_ids=[DEVICE_B],
        )
    with pytest.raises(ValidationError):  # ambiguous without competing candidates
        DeviceAttribution(status=AttributionStatus.AMBIGUOUS, candidate_device_ids=[DEVICE_A])
    with pytest.raises(ValidationError):  # unknown cannot carry a device
        DeviceAttribution(status=AttributionStatus.UNKNOWN, device_id=DEVICE_A)
    with pytest.raises(ValidationError):  # unknown cannot carry candidates
        DeviceAttribution(status=AttributionStatus.UNKNOWN, candidate_device_ids=[DEVICE_A])


# --- adapter capabilities --------------------------------------------------


def test_capability_defaults_to_unavailable():
    capabilities = PerDeviceTrafficCapabilities()

    assert capabilities.per_device_traffic is False
    assert capabilities.adapter is None
    assert capabilities.configured is False
    assert capabilities.measurement_scope is MeasurementScope.DEVICE
    assert capabilities.supported_sources == []
    assert capabilities.supported_directions == []
    assert capabilities.reliability_modes == []
    assert capabilities.separates_lan_local_traffic is False
    assert capabilities.identity_basis is None

    payload = json.loads(capabilities.model_dump_json())
    assert payload == {
        "adapter": None,
        "measurement_scope": "device",
        "configured": False,
        "per_device_traffic": False,
        "supported_sources": [],
        "supported_directions": [],
        "reliability_modes": [],
        "separates_lan_local_traffic": False,
        "identity_basis": None,
    }
    assert AdapterCapabilities().per_device_traffic is False  # base model default unchanged


def test_capability_cannot_be_true_without_details():
    with pytest.raises(ValidationError, match="supported_sources"):
        PerDeviceTrafficCapabilities(per_device_traffic=True)

    with pytest.raises(ValidationError, match="identity_basis"):
        PerDeviceTrafficCapabilities(
            per_device_traffic=True,
            configured=True,
            supported_sources=[DeviceTrafficSource.IPFIX],
            supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
            reliability_modes=[TrafficReliability.EXACT],
        )


def test_capability_cannot_be_true_without_being_configured():
    # Every descriptive field filled in, but the adapter says it is not configured.
    with pytest.raises(ValidationError, match="configured"):
        PerDeviceTrafficCapabilities(
            per_device_traffic=True,
            configured=False,
            supported_sources=[DeviceTrafficSource.IPFIX],
            supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
            reliability_modes=[TrafficReliability.EXACT],
            identity_basis=DeviceIdentityBasis.IP,
        )


def test_full_capability_round_trip():
    capabilities = PerDeviceTrafficCapabilities(
        adapter="openwrt-nlbwmon",
        configured=True,
        per_device_traffic=True,
        supported_sources=[DeviceTrafficSource.OPENWRT_NLBWMON],
        supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
        reliability_modes=[TrafficReliability.EXACT],
        separates_lan_local_traffic=True,
        identity_basis=DeviceIdentityBasis.MAC,
    )

    payload = json.loads(capabilities.model_dump_json())
    assert payload == {
        "adapter": "openwrt-nlbwmon",
        "measurement_scope": "device",
        "configured": True,
        "per_device_traffic": True,
        "supported_sources": ["openwrt_nlbwmon"],
        "supported_directions": ["upload", "download"],
        "reliability_modes": ["exact"],
        "separates_lan_local_traffic": True,
        "identity_basis": "mac",
    }
    assert PerDeviceTrafficCapabilities.model_validate(payload) == capabilities


@pytest.mark.parametrize("source", ["snmp", "netflow", "nlbwmon"])
def test_capability_rejects_unknown_source_names(source):
    with pytest.raises(ValidationError):
        PerDeviceTrafficCapabilities(supported_sources=[source])


def test_sampled_only_capability_is_representable():
    capabilities = PerDeviceTrafficCapabilities(
        adapter="sflow-receiver",
        configured=True,
        per_device_traffic=True,
        supported_sources=[DeviceTrafficSource.SFLOW],
        supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
        reliability_modes=[TrafficReliability.SAMPLED],
        separates_lan_local_traffic=False,
        identity_basis=DeviceIdentityBasis.IP,
    )

    payload = json.loads(capabilities.model_dump_json())
    assert payload["reliability_modes"] == ["sampled"]  # never advertised as exact
    assert payload["separates_lan_local_traffic"] is False
    assert payload["identity_basis"] == "ip"


async def test_existing_adapter_object_does_not_imply_capability():
    adapter = _UnconfiguredAdapter()

    assert isinstance(adapter, PerDeviceTrafficAdapter)  # satisfies the structural contract
    assert isinstance(object(), PerDeviceTrafficAdapter) is False

    advertised = await advertised_capabilities(adapter)

    assert advertised.per_device_traffic is False
    assert advertised.supported_sources == []
    assert advertised.identity_basis is None


async def test_claimed_capability_requires_a_healthy_source():
    unhealthy = _ClaimingAdapter(healthy=False)
    claimed = await unhealthy.capabilities()
    assert claimed.per_device_traffic is True  # what the adapter claims before gating

    advertised = await advertised_capabilities(unhealthy)
    assert advertised.per_device_traffic is False  # not attributable while the source is down
    assert advertised.supported_sources == claimed.supported_sources  # descriptive fields kept
    assert advertised.identity_basis is DeviceIdentityBasis.IP
    assert claimed.per_device_traffic is True  # the adapter's own model was not mutated


async def test_advertised_capabilities_rejects_unconfigured_claim():
    # Defence in depth: even a capability object that bypassed validation and claims
    # per-device traffic while unconfigured must not be advertised.
    class _BypassingAdapter(_ClaimingAdapter):
        async def capabilities(self) -> PerDeviceTrafficCapabilities:
            return PerDeviceTrafficCapabilities.model_construct(
                adapter=self.name,
                measurement_scope=MeasurementScope.DEVICE,
                configured=False,
                per_device_traffic=True,
                supported_sources=[DeviceTrafficSource.IPFIX],
                supported_directions=[TrafficDirection.DOWNLOAD],
                reliability_modes=[TrafficReliability.EXACT],
                separates_lan_local_traffic=False,
                identity_basis=DeviceIdentityBasis.IP,
            )

    advertised = await advertised_capabilities(_BypassingAdapter(healthy=True))

    assert advertised.per_device_traffic is False


async def test_healthy_configured_adapter_advertises_capability():
    healthy = _ClaimingAdapter(healthy=True)

    advertised = await advertised_capabilities(healthy)

    assert advertised == await healthy.capabilities()
    assert advertised.per_device_traffic is True
    assert advertised.measurement_scope is MeasurementScope.DEVICE
    assert advertised.supported_sources == [DeviceTrafficSource.IPFIX, DeviceTrafficSource.NETFLOW_V9]
    assert advertised.supported_directions == [TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD]
    assert advertised.reliability_modes == [TrafficReliability.EXACT, TrafficReliability.SAMPLED]
    assert advertised.separates_lan_local_traffic is True
    assert advertised.identity_basis is DeviceIdentityBasis.IP


# --- existing behavior stays unchanged ------------------------------------


def test_snmp_interface_capabilities_remain_unchanged():
    default = json.loads(SnmpCapabilities().model_dump_json())
    assert default == {
        "interface_traffic": False,
        "per_device_traffic": False,
        "adapter": "snmp-if-mib",
        "measurement_scope": "interface",
        "counter64": False,
        "counter32_fallback": False,
    }

    active = SnmpCapabilities(interface_traffic=True, counter64=True, counter32_fallback=True)
    payload = json.loads(active.model_dump_json())
    assert payload["interface_traffic"] is True
    assert payload["per_device_traffic"] is False  # IF-MIB is still interface-only
    assert payload["measurement_scope"] == "interface"
    assert payload["counter64"] is True
    assert payload["counter32_fallback"] is True

    with pytest.raises(ValidationError):  # IF-MIB can still never claim per-device traffic
        SnmpCapabilities(per_device_traffic=True)


def test_existing_inventory_models_remain_unchanged():
    assert list(Device.model_fields) == [
        "device_id",
        "mac_address",
        "mac_locally_administered",
        "ip_addresses",
        "hostname",
        "sources",
        "observations",
        "confidence",
        "online_status",
        "ambiguous",
        "last_seen",
        "discovery_timestamp",
    ]

    devices = _one_device()
    device_payload = json.loads(devices[0].model_dump_json())
    assert list(device_payload) == list(Device.model_fields)
    for forbidden in ("traffic", "bytes", "octets", "download", "upload"):
        assert forbidden not in json.dumps(device_payload).lower()

    result = DeviceInventoryResult(collected_at=T0, devices=devices)
    assert result.traffic_attribution_available is False
    result_payload = json.loads(result.model_dump_json())
    assert list(result_payload) == [
        "schema_version",
        "collected_at",
        "traffic_attribution_available",
        "devices",
        "conflicts",
        "sources",
        "unsupported_oids",
        "truncated",
        "warnings",
        "errors",
    ]
    assert result_payload["traffic_attribution_available"] is False
    with pytest.raises(ValidationError):  # the inventory can never claim traffic attribution
        DeviceInventoryResult(collected_at=T0, traffic_attribution_available=True)

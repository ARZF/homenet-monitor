"""Pure device identity tests: MAC/IP normalization and conservative source merging."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.core.devices import (
    Confidence,
    Device,
    DeviceObservation,
    DeviceSource,
    OnlineStatus,
    is_locally_administered,
    merge_observations,
    normalize_ipv4,
    normalize_mac,
)

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(seconds=30)
MAC_A = "a8:bb:cc:dd:ee:01"  # globally administered unicast
MAC_B = "a8:bb:cc:dd:ee:02"
MAC_C = "a4:5e:60:11:22:03"


def _obs(
    source: DeviceSource = DeviceSource.ARP_CACHE,
    ip: str = "192.168.1.10",
    mac: str = MAC_A,
    confidence: Confidence = Confidence.HIGH,
    **extra,
) -> DeviceObservation:
    return DeviceObservation(
        source=source,
        ip_address=ip,
        mac_address=mac,
        confidence=confidence,
        observed_at=T0,
        **extra,
    )


# --- normalization ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        ("aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff"),
        ("aabbccddeeff", "aa:bb:cc:dd:ee:ff"),
        ("aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
        ("0:1c:b3:aa:bb:cc", "00:1c:b3:aa:bb:cc"),
        ("2:0:5e:0:0:fb", "02:00:5e:00:00:fb"),
        ("  aa:bb:cc:dd:ee:01  ", "aa:bb:cc:dd:ee:01"),
    ],
)
def test_normalize_mac_accepts_common_forms(raw, expected):
    assert normalize_mac(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "ff:ff:ff:ff:ff:ff",  # broadcast
        "01:00:5e:00:00:16",  # IPv4 multicast
        "33:33:00:00:00:01",  # IPv6 multicast
        "00:00:00:00:00:00",  # placeholder
        "zz:bb:cc:dd:ee:ff",  # not hex
        "aa:bb:cc:dd:ee",  # too short
        "aa:bb:cc:dd:ee:ff:11",  # too long
        "aa:bb:cc:dd:ee:fff",  # bad group
        "aabb.ccdd.ee",  # bad Cisco form
        "",
        "not-a-mac",
    ],
)
def test_normalize_mac_rejects_unusable_values(raw):
    assert normalize_mac(raw) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("192.168.1.10", "192.168.1.10"), (" 10.0.0.7 ", "10.0.0.7"), ("0.0.0.1", "0.0.0.1")],
)
def test_normalize_ipv4_accepts_unicast_addresses(raw, expected):
    assert normalize_ipv4(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["224.0.0.251", "239.255.255.250", "255.255.255.255", "0.0.0.0", "192.168.1.256", "fe80::1", "abc", ""],
)
def test_normalize_ipv4_rejects_multicast_broadcast_and_invalid(raw):
    assert normalize_ipv4(raw) is None


@pytest.mark.parametrize(
    ("mac", "expected"),
    [
        ("00:11:22:33:44:55", False),  # globally administered
        ("a4:5e:60:11:22:03", False),
        ("02:aa:bb:cc:dd:ee", True),  # locally administered (typical randomized MAC)
        ("da:a1:19:00:00:01", True),
        ("0a:00:00:00:00:01", True),
    ],
)
def test_is_locally_administered(mac, expected):
    assert is_locally_administered(mac) is expected


# --- merging ---------------------------------------------------------------


def test_merge_empty_input():
    assert merge_observations([], discovery_timestamp=T0) == ([], [])


def test_same_observation_from_two_sources_is_one_device_with_provenance():
    observations = [
        _obs(),
        _obs(
            source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL,
            confidence=Confidence.MEDIUM,
            interface_index=2,
            entry_type="dynamic",
        ),
    ]

    devices, conflicts = merge_observations(observations, discovery_timestamp=T0)

    assert conflicts == []
    assert len(devices) == 1
    device = devices[0]
    assert device == Device(
        device_id=f"mac:{MAC_A}",
        mac_address=MAC_A,
        mac_locally_administered=False,
        ip_addresses=["192.168.1.10"],
        hostname=None,
        sources=[DeviceSource.ARP_CACHE, DeviceSource.SNMP_IP_NET_TO_PHYSICAL],
        observations=observations,
        confidence=Confidence.HIGH,
        online_status=OnlineStatus.UNKNOWN,
        ambiguous=False,
        last_seen=None,
        discovery_timestamp=T0,
    )


def test_exact_duplicate_observations_are_collapsed_but_distinct_ones_kept():
    duplicate = _obs()
    observations = [
        duplicate,
        duplicate,  # exact duplicate (same source, IP, MAC, interface)
        _obs(
            source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL,
            confidence=Confidence.MEDIUM,
            interface_index=1,
        ),
        _obs(
            source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL,
            confidence=Confidence.MEDIUM,
            interface_index=2,
        ),
    ]

    devices, _ = merge_observations(observations, discovery_timestamp=T0)

    assert len(devices) == 1
    assert len(devices[0].observations) == 3  # duplicate collapsed; both interfaces preserved


def test_multiple_ips_for_one_mac_merge_into_one_device():
    observations = [
        _obs(ip="192.168.1.12"),
        _obs(source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL, ip="192.168.1.10", confidence=Confidence.MEDIUM),
        _obs(ip="10.0.0.5"),
    ]

    devices, conflicts = merge_observations(observations, discovery_timestamp=T0)

    assert conflicts == []
    assert len(devices) == 1
    device = devices[0]
    assert device.ip_addresses == ["10.0.0.5", "192.168.1.10", "192.168.1.12"]
    assert device.ambiguous is False
    assert device.confidence is Confidence.HIGH
    assert device.sources == [DeviceSource.ARP_CACHE, DeviceSource.SNMP_IP_NET_TO_PHYSICAL]


def test_conflicting_macs_for_one_ip_are_reported_and_never_merged():
    observations = [
        _obs(ip="192.168.1.10", mac=MAC_A),
        _obs(
            source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL,
            ip="192.168.1.10",
            mac=MAC_B,
            confidence=Confidence.MEDIUM,
        ),
    ]

    devices, conflicts = merge_observations(observations, discovery_timestamp=T0)

    assert [device.device_id for device in devices] == [f"mac:{MAC_A}", f"mac:{MAC_B}"]
    for device in devices:
        assert device.ip_addresses == ["192.168.1.10"]
        assert device.ambiguous is True
        assert device.confidence is Confidence.LOW  # conflicting claim downgrades confidence
        assert len(device.observations) == 1  # each keeps only its own source's claim

    assert len(conflicts) == 1
    conflict = conflicts[0]
    assert conflict.kind == "same_ip_different_macs"
    assert conflict.ip_address == "192.168.1.10"
    assert conflict.mac_addresses == [MAC_A, MAC_B]
    assert conflict.sources == [DeviceSource.ARP_CACHE, DeviceSource.SNMP_IP_NET_TO_PHYSICAL]
    assert "not merged" in conflict.detail


def test_conflict_does_not_spill_onto_other_ips_of_the_same_mac():
    observations = [
        _obs(ip="192.168.1.10", mac=MAC_A),
        _obs(source=DeviceSource.SNMP_IP_NET_TO_MEDIA, ip="192.168.1.12", mac=MAC_A,
             confidence=Confidence.MEDIUM),
        _obs(source=DeviceSource.SNMP_IP_NET_TO_MEDIA, ip="192.168.1.10", mac=MAC_B,
             confidence=Confidence.MEDIUM),
    ]

    devices, conflicts = merge_observations(observations, discovery_timestamp=T0)

    by_mac = {device.mac_address: device for device in devices}
    assert by_mac[MAC_A].ip_addresses == ["192.168.1.10", "192.168.1.12"]
    assert by_mac[MAC_A].ambiguous is True
    assert by_mac[MAC_A].confidence is Confidence.LOW
    assert by_mac[MAC_B].ip_addresses == ["192.168.1.10"]
    assert by_mac[MAC_B].ambiguous is True
    assert [conflict.ip_address for conflict in conflicts] == ["192.168.1.10"]


def test_randomized_macs_are_flagged_and_not_merged_into_one_device():
    randomized_one = "02:aa:bb:cc:dd:01"
    randomized_two = "0a:aa:bb:cc:dd:02"
    observations = [
        _obs(ip="192.168.1.40", mac=randomized_one),
        _obs(source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL, ip="192.168.1.40", mac=randomized_two,
             confidence=Confidence.MEDIUM),
    ]

    devices, conflicts = merge_observations(observations, discovery_timestamp=T0)

    # Nothing but the MAC links observations, so two randomized MACs stay two devices.
    assert [device.device_id for device in devices] == [
        f"mac:{randomized_one}",
        f"mac:{randomized_two}",
    ]
    assert all(device.mac_locally_administered is True for device in devices)
    assert all(device.ambiguous is True for device in devices)
    assert len(conflicts) == 1
    assert conflicts[0].mac_addresses == [randomized_one, randomized_two]


def test_states_and_entry_types_never_claim_a_device_is_online():
    observations = [
        _obs(state="reachable", entry_type="dynamic"),
        _obs(source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL, confidence=Confidence.MEDIUM,
             entry_type="dynamic", interface_index=1),
    ]

    devices, _ = merge_observations(observations, discovery_timestamp=T0)

    assert devices[0].online_status is OnlineStatus.UNKNOWN
    assert devices[0].last_seen is None


def test_hostname_and_last_seen_propagate_only_when_a_source_provides_them():
    observations = [
        _obs(),
        _obs(source=DeviceSource.DHCP_LEASES, confidence=Confidence.MEDIUM, hostname="laptop",
             last_seen=T1),
    ]

    devices, _ = merge_observations(observations, discovery_timestamp=T0)

    assert devices[0].hostname == "laptop"
    assert devices[0].last_seen == T1


def test_merge_output_is_sorted_and_deterministic():
    observations = [
        _obs(ip="192.168.1.30", mac=MAC_C, confidence=Confidence.MEDIUM,
             source=DeviceSource.SNMP_IP_NET_TO_MEDIA),
        _obs(ip="192.168.1.10", mac=MAC_A),
        _obs(ip="192.168.1.11", mac=MAC_A),
    ]

    devices, conflicts = merge_observations(observations, discovery_timestamp=T0)

    assert [device.device_id for device in devices] == [f"mac:{MAC_C}", f"mac:{MAC_A}"]
    assert [device.device_id for device in devices] == sorted(device.device_id for device in devices)
    by_mac = {device.mac_address: device for device in devices}
    assert by_mac[MAC_A].ip_addresses == ["192.168.1.10", "192.168.1.11"]
    assert by_mac[MAC_C].ip_addresses == ["192.168.1.30"]
    assert conflicts == []


def test_device_json_has_identity_fields_and_no_traffic_fields():
    devices, _ = merge_observations([_obs()], discovery_timestamp=T0)

    payload = json.loads(devices[0].model_dump_json())

    assert list(payload) == [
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
    assert payload["device_id"] == f"mac:{MAC_A}"
    assert payload["online_status"] == "unknown"
    assert payload["confidence"] == "high"
    dumped = json.dumps(payload).lower()
    for forbidden in ("traffic", "octets", "bytes", "download", "upload", "rate"):
        assert forbidden not in dumped

"""Device inventory service tests: mocked ARP + SNMP neighbour sources, fixed clock, no network."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from pysnmp.hlapi.v3arch.asyncio import Integer, IpAddress, OctetString
from pysnmp.proto import errind

from app.adapters.arp import ArpCacheResult, ArpDiscoveryError
from app.adapters.dhcp import DhcpLease, DhcpLeaseProvider
from app.adapters.snmp.client import SnmpSession
from app.adapters.snmp.neighbors import (
    IP_NET_TO_MEDIA_NET_ADDRESS,
    IP_NET_TO_MEDIA_PHYS_ADDRESS,
    IP_NET_TO_MEDIA_TYPE,
    IP_NET_TO_PHYSICAL_ADDR_TYPE,
    IP_NET_TO_PHYSICAL_NET_ADDRESS,
    IP_NET_TO_PHYSICAL_PHYS_ADDRESS,
    IP_NET_TO_PHYSICAL_TYPE,
)
from app.core.config import SnmpSettings
from app.core.devices import Confidence, DeviceObservation, DeviceSource, OnlineStatus
from app.schemas.devices import DeviceInventoryResult
from app.services.inventory import DeviceInventory
from tests.snmp_fakes import batch, error_batch, install_walk, settings

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(seconds=30)
SNMP_HOST = "198.51.100.7"

MAC_A = "a8:bb:cc:dd:ee:01"  # globally administered unicast
MAC_B = "a8:bb:cc:dd:ee:02"
MAC_C = "a4:5e:60:11:22:03"
MAC_OCTETS = {MAC_A: bytes.fromhex("a8bbccddee01"), MAC_B: bytes.fromhex("a8bbccddee02"),
              MAC_C: bytes.fromhex("a45e60112203")}

MEDIA_MAC = IP_NET_TO_MEDIA_PHYS_ADDRESS
MEDIA_IP = IP_NET_TO_MEDIA_NET_ADDRESS
MEDIA_TYPE = IP_NET_TO_MEDIA_TYPE
PHYS_ADDRTYPE = IP_NET_TO_PHYSICAL_ADDR_TYPE
PHYS_ADDR = IP_NET_TO_PHYSICAL_NET_ADDRESS
PHYS_MAC = IP_NET_TO_PHYSICAL_PHYS_ADDRESS
PHYS_TYPE = IP_NET_TO_PHYSICAL_TYPE


# --- helpers ---------------------------------------------------------------


def _arp_obs(ip: str = "192.168.1.10", mac: str = MAC_A, **extra) -> DeviceObservation:
    return DeviceObservation(
        source=DeviceSource.ARP_CACHE,
        ip_address=ip,
        mac_address=mac,
        confidence=Confidence.HIGH,
        observed_at=T0,
        entry_type="dynamic",
        **extra,
    )


def _arp_result(*observations: DeviceObservation, method: str = "windows_arp") -> ArpCacheResult:
    return ArpCacheResult(observations=list(observations), method=method)


def _no_snmp_config() -> SnmpSettings:
    return SnmpSettings.model_validate({})


def _snmp_config(**overrides) -> SnmpSettings:
    values = {"host": SNMP_HOST, "version": "2c", "community": "never-leak-this"}
    values.update(overrides)
    return SnmpSettings.model_validate(values)


def _inventory(
    *,
    arp_result: ArpCacheResult | None = None,
    arp_error: ArpDiscoveryError | None = None,
    settings_loader=None,
    dhcp_providers=(),
) -> DeviceInventory:
    def fake_arp(*, timestamp):
        if arp_error is not None:
            raise arp_error
        return arp_result if arp_result is not None else _arp_result()

    return DeviceInventory(
        arp_discoverer=fake_arp,
        settings_loader=settings_loader or _no_snmp_config,
        dhcp_providers=dhcp_providers,
        clock=lambda: T0,
    )


def _physical_columns(resolve_varbind, rows: dict[tuple[int, str], tuple[str, int]]) -> dict:
    """ipNetToPhysicalTable columns for IPv4 entries {(ifIndex, ip): (mac, type code)}."""
    addr_types, addrs, macs, types = [], [], [], []
    for (if_index, ip), (mac, type_code) in rows.items():
        octets = bytes(int(part) for part in ip.split("."))
        suffix = ".".join(str(part) for part in (if_index, 1, 4, *octets))
        addr_types.append((f"{PHYS_ADDRTYPE}.{suffix}", Integer(1)))
        addrs.append((f"{PHYS_ADDR}.{suffix}", OctetString(octets)))
        macs.append((f"{PHYS_MAC}.{suffix}", OctetString(MAC_OCTETS[mac])))
        types.append((f"{PHYS_TYPE}.{suffix}", Integer(type_code)))
    return {
        PHYS_ADDRTYPE: [batch(resolve_varbind, *addr_types)],
        PHYS_ADDR: [batch(resolve_varbind, *addrs)],
        PHYS_MAC: [batch(resolve_varbind, *macs)],
        PHYS_TYPE: [batch(resolve_varbind, *types)],
    }


def _media_columns(resolve_varbind, rows: dict[tuple[int, str], tuple[str, int]]) -> dict:
    """ipNetToMediaTable columns for {(ifIndex, ip): (mac, type code)}."""
    macs, ips, types = [], [], []
    for (if_index, ip), (mac, type_code) in rows.items():
        suffix = f"{if_index}.{ip}"
        macs.append((f"{MEDIA_MAC}.{suffix}", OctetString(MAC_OCTETS[mac])))
        ips.append((f"{MEDIA_IP}.{suffix}", IpAddress(ip)))
        types.append((f"{MEDIA_TYPE}.{suffix}", Integer(type_code)))
    return {
        MEDIA_MAC: [batch(resolve_varbind, *macs)],
        MEDIA_IP: [batch(resolve_varbind, *ips)],
        MEDIA_TYPE: [batch(resolve_varbind, *types)],
    }


# --- merging across sources ------------------------------------------------


async def test_inventory_merges_arp_and_snmp_neighbour_into_one_device(monkeypatch, resolve_varbind):
    install_walk(
        monkeypatch,
        _physical_columns(resolve_varbind, {(2, "192.168.1.10"): (MAC_A, 3)}),
    )
    inventory = _inventory(
        arp_result=_arp_result(_arp_obs(ip="192.168.1.10", mac=MAC_A)),
        settings_loader=lambda: _snmp_config(),
    )

    result = await inventory.collect()

    assert isinstance(result, DeviceInventoryResult)
    assert result.schema_version == "1"
    assert result.collected_at == T0
    assert result.traffic_attribution_available is False
    assert result.conflicts == []
    assert result.truncated is False
    assert result.warnings == []
    assert result.errors == []

    assert len(result.devices) == 1
    device = result.devices[0]
    assert device.device_id == f"mac:{MAC_A}"
    assert device.mac_address == MAC_A
    assert device.mac_locally_administered is False
    assert device.ip_addresses == ["192.168.1.10"]
    assert device.hostname is None
    assert device.sources == [DeviceSource.ARP_CACHE, DeviceSource.SNMP_IP_NET_TO_PHYSICAL]
    assert [(o.source, o.confidence, o.interface_index, o.entry_type) for o in device.observations] == [
        (DeviceSource.ARP_CACHE, Confidence.HIGH, None, "dynamic"),
        (DeviceSource.SNMP_IP_NET_TO_PHYSICAL, Confidence.MEDIUM, 2, "dynamic"),
    ]
    assert device.confidence is Confidence.HIGH  # strongest supporting observation
    assert device.online_status is OnlineStatus.UNKNOWN
    assert device.ambiguous is False
    assert device.last_seen is None
    assert device.discovery_timestamp == T0

    sources = {report.source: report for report in result.sources}
    assert sources[DeviceSource.ARP_CACHE].status == "ok"
    assert sources[DeviceSource.ARP_CACHE].observations == 1
    assert sources[DeviceSource.ARP_CACHE].detail == "method: windows_arp"
    assert sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].status == "unsupported"
    assert sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].observations == 0
    assert sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].detail is not None
    assert sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].status == "ok"
    assert sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].observations == 1
    assert sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].detail is None
    assert sources[DeviceSource.DHCP_LEASES].status == "not_configured"
    assert sources[DeviceSource.DHCP_LEASES].observations == 0
    assert "no DHCP lease provider" in sources[DeviceSource.DHCP_LEASES].detail

    assert [(o.name, o.oid) for o in result.unsupported_oids] == [
        ("ipNetToMediaPhysAddress", MEDIA_MAC),
        ("ipNetToMediaNetAddress", MEDIA_IP),
        ("ipNetToMediaType", MEDIA_TYPE),
    ]
    assert all(o.reason == "agent returned no objects under this OID" for o in result.unsupported_oids)


async def test_inventory_reports_multiple_ips_and_conflicts(monkeypatch, resolve_varbind):
    install_walk(
        monkeypatch,
        _physical_columns(
            resolve_varbind,
            {(2, "192.168.1.12"): (MAC_C, 3), (2, "192.168.1.20"): (MAC_A, 3)},
        ),
    )
    inventory = _inventory(
        arp_result=_arp_result(
            _arp_obs(ip="192.168.1.10", mac=MAC_A),
            _arp_obs(ip="192.168.1.11", mac=MAC_A),
            _arp_obs(ip="192.168.1.12", mac=MAC_B),
        ),
        settings_loader=lambda: _snmp_config(),
    )

    result = await inventory.collect()

    by_mac = {device.mac_address: device for device in result.devices}
    assert list(by_mac) == [MAC_C, MAC_A, MAC_B]  # sorted by device_id

    multi_homed = by_mac[MAC_A]
    assert multi_homed.ip_addresses == ["192.168.1.10", "192.168.1.11", "192.168.1.20"]  # not a conflict
    assert multi_homed.ambiguous is False
    assert multi_homed.confidence is Confidence.HIGH

    for contested in (MAC_B, MAC_C):
        assert by_mac[contested].ip_addresses == ["192.168.1.12"]
        assert by_mac[contested].ambiguous is True
        assert by_mac[contested].confidence is Confidence.LOW
        assert len(by_mac[contested].observations) == 1  # claims stay separate

    assert len(result.conflicts) == 1
    conflict = result.conflicts[0]
    assert conflict.kind == "same_ip_different_macs"
    assert conflict.ip_address == "192.168.1.12"
    assert conflict.mac_addresses == [MAC_C, MAC_B]
    assert conflict.sources == [DeviceSource.ARP_CACHE, DeviceSource.SNMP_IP_NET_TO_PHYSICAL]
    assert "not merged" in conflict.detail

    assert result.errors == []
    assert result.traffic_attribution_available is False


async def test_inventory_media_table_rows_are_used_too(monkeypatch, resolve_varbind):
    install_walk(
        monkeypatch,
        _media_columns(resolve_varbind, {(1, "192.168.1.50"): (MAC_C, 4)}),
    )
    inventory = _inventory(arp_result=_arp_result(), settings_loader=lambda: _snmp_config())

    result = await inventory.collect()

    assert len(result.devices) == 1
    device = result.devices[0]
    assert device.device_id == f"mac:{MAC_C}"
    assert device.ip_addresses == ["192.168.1.50"]
    assert device.sources == [DeviceSource.SNMP_IP_NET_TO_MEDIA]
    assert device.observations[0].entry_type == "static"
    assert device.observations[0].interface_index == 1
    assert device.confidence is Confidence.MEDIUM
    sources = {report.source: report for report in result.sources}
    assert sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].status == "ok"
    assert sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].status == "unsupported"


# --- empty results, missing configuration, failures ------------------------


async def test_inventory_empty_discovery_is_a_clear_empty_result(monkeypatch):
    walk_calls = install_walk(monkeypatch, {})
    inventory = _inventory(arp_result=_arp_result(method="proc_net_arp"))

    result = await inventory.collect()

    assert walk_calls == []  # no SNMP configuration -> no SNMP requests at all
    assert result.devices == []
    assert result.conflicts == []
    assert result.errors == []
    assert result.warnings == []
    assert result.truncated is False
    assert result.unsupported_oids == []
    assert result.traffic_attribution_available is False

    sources = {report.source: report for report in result.sources}
    assert (sources[DeviceSource.ARP_CACHE].status, sources[DeviceSource.ARP_CACHE].detail) == (
        "empty",
        "method: proc_net_arp",
    )
    for source in (DeviceSource.SNMP_IP_NET_TO_MEDIA, DeviceSource.SNMP_IP_NET_TO_PHYSICAL):
        assert sources[source].status == "not_configured"
        for env_name in ("HOMENET_SNMP_HOST", "HOMENET_SNMP_VERSION", "HOMENET_SNMP_COMMUNITY"):
            assert env_name in sources[source].detail
    assert sources[DeviceSource.DHCP_LEASES].status == "not_configured"

    payload = json.loads(result.model_dump_json())
    assert payload["devices"] == []
    assert payload["traffic_attribution_available"] is False
    assert [report["status"] for report in payload["sources"]] == [
        "empty",
        "not_configured",
        "not_configured",
        "not_configured",
    ]


async def test_inventory_works_without_snmp_configuration(monkeypatch):
    walk_calls = install_walk(monkeypatch, {})
    inventory = _inventory(arp_result=_arp_result(_arp_obs()))

    result = await inventory.collect()

    assert walk_calls == []
    assert result.errors == []  # missing SNMP config is not fatal for device inventory
    assert len(result.devices) == 1
    assert result.devices[0].device_id == f"mac:{MAC_A}"
    sources = {report.source: report for report in result.sources}
    assert sources[DeviceSource.ARP_CACHE].status == "ok"
    assert sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].status == "not_configured"


async def test_inventory_invalid_snmp_configuration_is_honest_and_hides_secret(monkeypatch):
    walk_calls = install_walk(monkeypatch, {})
    inventory = _inventory(
        arp_result=_arp_result(_arp_obs()),
        settings_loader=lambda: _snmp_config(port="not-a-port"),
    )

    result = await inventory.collect()

    assert walk_calls == []
    assert result.errors == []
    assert len(result.devices) == 1
    snmp_reports = [
        report
        for report in result.sources
        if report.source in (DeviceSource.SNMP_IP_NET_TO_MEDIA, DeviceSource.SNMP_IP_NET_TO_PHYSICAL)
    ]
    assert all(report.status == "not_configured" for report in snmp_reports)
    assert all("HOMENET_SNMP_PORT" in report.detail for report in snmp_reports)
    assert "never-leak-this" not in result.model_dump_json()


async def test_inventory_arp_failure_keeps_snmp_results(monkeypatch, resolve_varbind):
    install_walk(
        monkeypatch,
        _physical_columns(resolve_varbind, {(2, "192.168.1.10"): (MAC_A, 3)}),
    )
    inventory = _inventory(
        arp_error=ArpDiscoveryError("arp -a exited with 1: boom"),
        settings_loader=lambda: _snmp_config(),
    )

    result = await inventory.collect()

    assert len(result.devices) == 1
    assert result.devices[0].sources == [DeviceSource.SNMP_IP_NET_TO_PHYSICAL]
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.stage, error.operation, error.status) == (
        "arp_cache",
        "discover_arp_cache",
        "arp_cache_unavailable",
    )
    assert "arp -a exited with 1: boom" in error.detail
    sources = {report.source: report for report in result.sources}
    assert sources[DeviceSource.ARP_CACHE].status == "error"
    assert "boom" in sources[DeviceSource.ARP_CACHE].detail
    assert sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].status == "ok"


async def test_inventory_snmp_timeout_keeps_arp_devices(monkeypatch):
    install_walk(monkeypatch, {MEDIA_MAC: [error_batch(errind.RequestTimedOut())]})
    inventory = _inventory(
        arp_result=_arp_result(_arp_obs()),
        settings_loader=lambda: _snmp_config(),
    )

    result = await inventory.collect()

    assert len(result.devices) == 1
    assert result.devices[0].device_id == f"mac:{MAC_A}"
    assert result.truncated is False
    assert result.conflicts == []
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.stage, error.operation, error.status, error.oid) == (
        "snmp_neighbors",
        "walk ipNetToMediaPhysAddress",
        "timeout",
        MEDIA_MAC,
    )
    assert "cannot distinguish" in error.detail
    sources = {report.source: report for report in result.sources}
    assert sources[DeviceSource.ARP_CACHE].status == "ok"
    assert sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].status == "error"
    assert sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].status == "skipped"
    assert "not attempted" in sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].detail


async def test_inventory_unsupported_snmp_tables_are_reported(monkeypatch):
    install_walk(monkeypatch, {})  # every neighbour walk returns nothing
    inventory = _inventory(
        arp_result=_arp_result(_arp_obs()),
        settings_loader=lambda: _snmp_config(),
    )

    result = await inventory.collect()

    assert len(result.devices) == 1
    assert result.errors == []  # unsupported tables are not errors
    assert result.warnings == []
    assert len(result.unsupported_oids) == 7  # 3 ipNetToMedia + 4 ipNetToPhysical columns
    sources = {report.source: report for report in result.sources}
    assert sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].status == "unsupported"
    assert sources[DeviceSource.SNMP_IP_NET_TO_PHYSICAL].status == "unsupported"
    assert "may not implement" in sources[DeviceSource.SNMP_IP_NET_TO_MEDIA].detail


async def test_inventory_truncated_walk_is_flagged(monkeypatch, resolve_varbind):
    real_walk = SnmpSession.walk

    async def limited_walk(self, oid, **kwargs):
        return await real_walk(self, oid, max_rows=1, **kwargs)

    monkeypatch.setattr(SnmpSession, "walk", limited_walk)
    install_walk(
        monkeypatch,
        _media_columns(
            resolve_varbind,
            {(1, "192.168.1.10"): (MAC_A, 3), (1, "192.168.1.11"): (MAC_B, 3)},
        ),
    )
    inventory = _inventory(arp_result=_arp_result(), settings_loader=lambda: _snmp_config())

    result = await inventory.collect()

    assert result.truncated is True
    assert result.errors == []
    assert len(result.devices) == 1  # only the rows actually read
    assert result.devices[0].ip_addresses == ["192.168.1.10"]
    assert [w.operation for w in result.warnings] == [
        "walk ipNetToMediaPhysAddress",
        "walk ipNetToMediaNetAddress",
        "walk ipNetToMediaType",
    ]
    assert all(w.stage == "snmp_neighbors" for w in result.warnings)
    assert all("incomplete" in w.detail for w in result.warnings)
    payload = json.loads(result.model_dump_json())
    assert payload["truncated"] is True
    assert payload["warnings"][0]["stage"] == "snmp_neighbors"


# --- DHCP provider extension point -----------------------------------------


class _FakeProvider:
    name = "fake-dhcp"

    def __init__(self, leases):
        self._leases = leases

    async def discover_leases(self):
        return self._leases


class _FailingProvider:
    name = "broken-dhcp"

    async def discover_leases(self):
        raise RuntimeError("connection refused")


async def test_dhcp_provider_leases_are_merged_without_inventing_data():
    provider = _FakeProvider(
        [
            DhcpLease(
                ip_address="192.168.1.30",
                mac_address="AA-BB-CC-DD-EE-03",
                hostname="laptop",
                last_seen=T1,
            ),
            DhcpLease(ip_address="192.168.1.31", hostname="printer"),  # no MAC: no identity anchor
        ]
    )
    assert isinstance(provider, DhcpLeaseProvider)

    result = await _inventory(arp_result=_arp_result(), dhcp_providers=[provider]).collect()

    assert len(result.devices) == 1
    device = result.devices[0]
    assert device.device_id == "mac:aa:bb:cc:dd:ee:03"
    assert device.ip_addresses == ["192.168.1.30"]
    assert device.hostname == "laptop"
    assert device.sources == [DeviceSource.DHCP_LEASES]
    assert device.confidence is Confidence.MEDIUM
    assert device.last_seen == T1
    assert device.online_status is OnlineStatus.UNKNOWN  # a lease does not prove the device is online
    dhcp_report = next(r for r in result.sources if r.source is DeviceSource.DHCP_LEASES)
    assert (dhcp_report.status, dhcp_report.observations) == ("ok", 1)
    assert dhcp_report.detail == "providers: fake-dhcp"
    assert result.errors == []


async def test_failing_dhcp_provider_is_reported_and_other_sources_survive():
    result = await _inventory(
        arp_result=_arp_result(_arp_obs()),
        dhcp_providers=[_FailingProvider()],
    ).collect()

    assert len(result.devices) == 1
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.stage, error.operation, error.status) == (
        "dhcp_leases",
        "discover_leases (broken-dhcp)",
        "provider_error",
    )
    assert "RuntimeError: connection refused" in error.detail
    dhcp_report = next(r for r in result.sources if r.source is DeviceSource.DHCP_LEASES)
    assert dhcp_report.status == "error"
    assert dhcp_report.observations == 0


# --- JSON contract ---------------------------------------------------------


async def test_inventory_json_contract_separates_devices_from_traffic(monkeypatch, resolve_varbind):
    install_walk(
        monkeypatch,
        _physical_columns(resolve_varbind, {(2, "192.168.1.10"): (MAC_A, 3)}),
    )
    inventory = _inventory(
        arp_result=_arp_result(_arp_obs()),
        settings_loader=lambda: _snmp_config(community="never-leak-this"),
    )

    result = await inventory.collect()
    dumped = result.model_dump_json()
    payload = json.loads(dumped)

    assert list(payload) == [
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
    assert payload["schema_version"] == "1"
    assert payload["traffic_attribution_available"] is False

    device = payload["devices"][0]
    assert list(device) == [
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
    assert device["online_status"] == "unknown"
    assert device["last_seen"] is None
    assert device["ambiguous"] is False

    lowered = dumped.lower()
    for forbidden in ("octets", "bytes", "download", "upload", "traffic_attribution\": true"):
        assert forbidden not in lowered
    assert "never-leak-this" not in dumped

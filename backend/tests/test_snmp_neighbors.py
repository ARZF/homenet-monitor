"""Tests for SNMP neighbour discovery (IP-MIB tables) with mocked SNMP exchanges."""

from __future__ import annotations

import pytest
from pysnmp.error import PySnmpError
from pysnmp.hlapi.v3arch.asyncio import Integer, IpAddress, OctetString
from pysnmp.proto import errind

from app.adapters.snmp import client
from app.adapters.snmp.client import SnmpSession
from app.adapters.snmp.errors import HealthStatus
from app.adapters.snmp.neighbors import (
    IP_NET_TO_MEDIA_NET_ADDRESS,
    IP_NET_TO_MEDIA_PHYS_ADDRESS,
    IP_NET_TO_MEDIA_TABLE,
    IP_NET_TO_MEDIA_TYPE,
    IP_NET_TO_PHYSICAL_ADDR_TYPE,
    IP_NET_TO_PHYSICAL_NET_ADDRESS,
    IP_NET_TO_PHYSICAL_PHYS_ADDRESS,
    IP_NET_TO_PHYSICAL_TABLE,
    IP_NET_TO_PHYSICAL_TYPE,
    discover_neighbors,
)
from app.core.devices import Confidence, DeviceSource
from tests.snmp_fakes import batch, error_batch, install_walk, settings

MEDIA_MAC = IP_NET_TO_MEDIA_PHYS_ADDRESS
MEDIA_IP = IP_NET_TO_MEDIA_NET_ADDRESS
MEDIA_TYPE = IP_NET_TO_MEDIA_TYPE
PHYS_ADDRTYPE = IP_NET_TO_PHYSICAL_ADDR_TYPE
PHYS_ADDR = IP_NET_TO_PHYSICAL_NET_ADDRESS
PHYS_MAC = IP_NET_TO_PHYSICAL_PHYS_ADDRESS
PHYS_TYPE = IP_NET_TO_PHYSICAL_TYPE

MAC_A = bytes.fromhex("aabbccddee01")
MAC_B = bytes.fromhex("aabbccddee02")
MAC_C = bytes.fromhex("020000000003")


def _media_suffix(if_index: int, ip: str) -> str:
    return f"{if_index}.{ip}"


def _media_columns(resolve_varbind, rows: dict[tuple[int, str], tuple[bytes, int]]) -> dict:
    """Build ipNetToMediaTable column batches from {(ifIndex, ip): (mac bytes, type code)}."""
    macs, ips, types = [], [], []
    for (if_index, ip), (mac, type_code) in rows.items():
        suffix = _media_suffix(if_index, ip)
        macs.append((f"{MEDIA_MAC}.{suffix}", OctetString(mac)))
        ips.append((f"{MEDIA_IP}.{suffix}", IpAddress(ip)))
        types.append((f"{MEDIA_TYPE}.{suffix}", Integer(type_code)))
    return {
        MEDIA_MAC: [batch(resolve_varbind, *macs)],
        MEDIA_IP: [batch(resolve_varbind, *ips)],
        MEDIA_TYPE: [batch(resolve_varbind, *types)],
    }


def _physical_suffix(if_index: int, addr_type: int, address: bytes) -> str:
    return ".".join(str(part) for part in (if_index, addr_type, len(address), *address))


def _physical_columns(resolve_varbind, entries: list[tuple[int, int, bytes, bytes, int]]) -> dict:
    """Build ipNetToPhysicalTable column batches from (ifIndex, addrType, addr, mac, type)."""
    addr_types, addrs, macs, types = [], [], [], []
    for if_index, addr_type, address, mac, type_code in entries:
        suffix = _physical_suffix(if_index, addr_type, address)
        addr_types.append((f"{PHYS_ADDRTYPE}.{suffix}", Integer(addr_type)))
        addrs.append((f"{PHYS_ADDR}.{suffix}", OctetString(address)))
        macs.append((f"{PHYS_MAC}.{suffix}", OctetString(mac)))
        types.append((f"{PHYS_TYPE}.{suffix}", Integer(type_code)))
    return {
        PHYS_ADDRTYPE: [batch(resolve_varbind, *addr_types)],
        PHYS_ADDR: [batch(resolve_varbind, *addrs)],
        PHYS_MAC: [batch(resolve_varbind, *macs)],
        PHYS_TYPE: [batch(resolve_varbind, *types)],
    }


def _ipv4(last_octet: int) -> bytes:
    return bytes([192, 168, 1, last_octet])


# --- ipNetToMediaTable -----------------------------------------------------


async def test_ip_net_to_media_rows_become_observations(monkeypatch, resolve_varbind):
    columns = _media_columns(
        resolve_varbind,
        {(1, "192.168.1.10"): (MAC_A, 3), (1, "192.168.1.11"): (MAC_B, 4)},
    )
    walk_calls = install_walk(monkeypatch, columns)

    result = await discover_neighbors(settings())

    assert result.snmp_available is True
    assert (result.host, result.port, result.version) == ("192.0.2.10", 161, "2c")
    media_result, physical_result = result.tables

    assert media_result.source is DeviceSource.SNMP_IP_NET_TO_MEDIA
    assert (media_result.table_name, media_result.table_oid) == (
        "ipNetToMediaTable",
        IP_NET_TO_MEDIA_TABLE,
    )
    assert media_result.status == "ok"
    assert media_result.detail is None
    assert media_result.errors == []
    assert media_result.warnings == []
    assert media_result.truncated is False
    assert [o.name for o in media_result.supported_oids] == [
        "ipNetToMediaPhysAddress",
        "ipNetToMediaNetAddress",
        "ipNetToMediaType",
    ]
    assert [
        (o.ip_address, o.mac_address, o.interface_index, o.entry_type)
        for o in media_result.observations
    ] == [
        ("192.168.1.10", "aa:bb:cc:dd:ee:01", 1, "dynamic"),
        ("192.168.1.11", "aa:bb:cc:dd:ee:02", 1, "static"),
    ]
    for observation in media_result.observations:
        assert observation.source is DeviceSource.SNMP_IP_NET_TO_MEDIA
        assert observation.confidence is Confidence.MEDIUM
        assert observation.observed_at == result.collected_at
        assert observation.state is None
        assert observation.hostname is None
        assert observation.last_seen is None

    # The agent has no ipNetToPhysicalTable: reported honestly, not as an empty success.
    assert physical_result.source is DeviceSource.SNMP_IP_NET_TO_PHYSICAL
    assert (physical_result.table_name, physical_result.table_oid) == (
        "ipNetToPhysicalTable",
        IP_NET_TO_PHYSICAL_TABLE,
    )
    assert physical_result.status == "unsupported"
    assert "ipNetToPhysicalTable" in physical_result.detail
    assert physical_result.observations == []
    assert [o.name for o in physical_result.unsupported_oids] == [
        "ipNetToPhysicalNetAddressType",
        "ipNetToPhysicalNetAddress",
        "ipNetToPhysicalPhysAddress",
        "ipNetToPhysicalType",
    ]
    assert all("no objects" in o.reason for o in physical_result.unsupported_oids)
    assert physical_result.errors == []

    assert walk_calls == [
        MEDIA_MAC,
        MEDIA_IP,
        MEDIA_TYPE,
        PHYS_ADDRTYPE,
        PHYS_ADDR,
        PHYS_MAC,
        PHYS_TYPE,
    ]


async def test_media_table_skips_invalid_placeholder_and_incomplete_entries(
    monkeypatch, resolve_varbind
):
    columns = {
        MEDIA_MAC: [
            batch(
                resolve_varbind,
                (f"{MEDIA_MAC}.1.192.168.1.10", OctetString(MAC_A)),
                (f"{MEDIA_MAC}.1.192.168.1.11", OctetString(MAC_B)),
                (f"{MEDIA_MAC}.1.192.168.1.12", OctetString(b"\x00" * 6)),
                (f"{MEDIA_MAC}.1.192.168.1.99", OctetString(MAC_C)),  # no matching IP row
                (f"{MEDIA_MAC}.1.192.168.1.13", OctetString(bytes.fromhex("ffffffffffff"))),
            )
        ],
        MEDIA_IP: [
            batch(
                resolve_varbind,
                (f"{MEDIA_IP}.1.192.168.1.10", IpAddress("192.168.1.10")),
                (f"{MEDIA_IP}.1.192.168.1.11", IpAddress("192.168.1.11")),
                (f"{MEDIA_IP}.1.192.168.1.12", IpAddress("192.168.1.12")),
                (f"{MEDIA_IP}.1.192.168.1.13", IpAddress("192.168.1.13")),
            )
        ],
        MEDIA_TYPE: [
            batch(
                resolve_varbind,
                (f"{MEDIA_TYPE}.1.192.168.1.10", Integer(3)),
                (f"{MEDIA_TYPE}.1.192.168.1.11", Integer(2)),  # invalid(2): entry is not valid
                (f"{MEDIA_TYPE}.1.192.168.1.12", Integer(3)),
                (f"{MEDIA_TYPE}.1.192.168.1.13", Integer(3)),
            )
        ],
    }
    install_walk(monkeypatch, columns)

    result = await discover_neighbors(settings())

    media_result = result.tables[0]
    assert media_result.status == "ok"
    assert [o.ip_address for o in media_result.observations] == ["192.168.1.10"]
    assert media_result.observations[0].mac_address == "aa:bb:cc:dd:ee:01"


async def test_media_table_works_without_type_column(monkeypatch, resolve_varbind):
    columns = _media_columns(resolve_varbind, {(3, "192.168.1.30"): (MAC_A, 3)})
    columns.pop(MEDIA_TYPE)
    install_walk(monkeypatch, columns)

    result = await discover_neighbors(settings())

    media_result = result.tables[0]
    assert media_result.status == "ok"
    assert [o.name for o in media_result.unsupported_oids] == ["ipNetToMediaType"]
    assert [
        (o.ip_address, o.mac_address, o.interface_index, o.entry_type)
        for o in media_result.observations
    ] == [("192.168.1.30", "aa:bb:cc:dd:ee:01", 3, None)]


# --- ipNetToPhysicalTable --------------------------------------------------


async def test_ip_net_to_physical_table_converts_ipv4_rows_only(monkeypatch, resolve_varbind):
    ipv6 = bytes.fromhex("fe800000000000000000000000000001")
    columns = _physical_columns(
        resolve_varbind,
        [
            (2, 1, _ipv4(20), MAC_A, 3),
            (2, 1, _ipv4(21), MAC_C, 5),
            (2, 2, ipv6, MAC_B, 3),  # IPv6 neighbour: skipped
            (2, 1, _ipv4(22), b"\x00" * 6, 3),  # placeholder MAC: skipped
            (2, 1, _ipv4(23), MAC_B, 2),  # invalid(2) entry: skipped
            (2, 1, _ipv4(24), bytes.fromhex("ffffffffffff"), 3),  # broadcast MAC: skipped
        ],
    )
    install_walk(monkeypatch, columns)

    result = await discover_neighbors(settings())

    media_result, physical_result = result.tables
    assert media_result.status == "unsupported"
    assert len(media_result.unsupported_oids) == 3
    assert physical_result.status == "ok"
    assert physical_result.detail is None
    assert [
        (o.ip_address, o.mac_address, o.interface_index, o.entry_type)
        for o in physical_result.observations
    ] == [
        ("192.168.1.20", "aa:bb:cc:dd:ee:01", 2, "dynamic"),
        ("192.168.1.21", "02:00:00:00:00:03", 2, "local"),
    ]
    for observation in physical_result.observations:
        assert observation.source is DeviceSource.SNMP_IP_NET_TO_PHYSICAL
        assert observation.confidence is Confidence.MEDIUM
        assert observation.observed_at == result.collected_at


# --- unsupported / failures / truncation -----------------------------------


async def test_unsupported_neighbor_tables_are_reported_honestly(monkeypatch):
    walk_calls = install_walk(monkeypatch, {})

    result = await discover_neighbors(settings())

    assert len(walk_calls) == 7  # every column was tried
    assert result.snmp_available is True  # the agent answered; the tables are just absent
    for table_result in result.tables:
        assert table_result.status == "unsupported"
        assert table_result.observations == []
        assert table_result.errors == []
        assert table_result.supported_oids == []
        assert table_result.detail is not None
        assert table_result.table_name in table_result.detail
    assert len(result.tables[0].unsupported_oids) == 3
    assert len(result.tables[1].unsupported_oids) == 4
    all_unsupported = [o for table in result.tables for o in table.unsupported_oids]
    assert all(o.reason == "agent returned no objects under this OID" for o in all_unsupported)


async def test_timeout_on_first_table_skips_the_second_table(monkeypatch):
    walk_calls = install_walk(monkeypatch, {MEDIA_MAC: [error_batch(errind.RequestTimedOut())]})

    result = await discover_neighbors(settings())

    media_result, physical_result = result.tables
    assert result.snmp_available is False
    assert media_result.status == "error"
    assert "walk ipNetToMediaPhysAddress" in media_result.detail
    assert [(e.operation, e.status) for e in media_result.errors] == [
        ("walk ipNetToMediaPhysAddress", HealthStatus.TIMEOUT)
    ]
    assert "cannot distinguish" in media_result.errors[0].detail
    assert media_result.observations == []
    assert media_result.supported_oids == []
    assert media_result.unsupported_oids == []  # a timeout is not an unsupported OID
    assert physical_result.status == "skipped"
    assert "not attempted" in physical_result.detail
    assert physical_result.errors == []
    assert physical_result.observations == []
    assert walk_calls == [MEDIA_MAC]  # stopped right after the fatal timeout


async def test_transport_failure_is_wrapped_and_reported(monkeypatch):
    failure = PySnmpError("Bad IPv4/UDP transport address router.invalid@161")
    install_walk(monkeypatch, {MEDIA_MAC: failure})

    result = await discover_neighbors(settings())

    media_result, physical_result = result.tables
    assert media_result.status == "error"
    error = media_result.errors[0]
    assert error.operation == "walk ipNetToMediaPhysAddress"
    assert error.status is HealthStatus.NETWORK_ERROR
    assert "SNMP transport failure" in error.detail
    assert physical_result.status == "skipped"


async def test_truncated_neighbor_walk_is_flagged(monkeypatch, resolve_varbind):
    real_walk = SnmpSession.walk

    async def limited_walk(self, oid, **kwargs):
        return await real_walk(self, oid, max_rows=1, **kwargs)

    monkeypatch.setattr(SnmpSession, "walk", limited_walk)
    columns = _media_columns(
        resolve_varbind,
        {(1, "192.168.1.10"): (MAC_A, 3), (1, "192.168.1.11"): (MAC_B, 3)},
    )
    install_walk(monkeypatch, columns)

    result = await discover_neighbors(settings())

    media_result = result.tables[0]
    assert media_result.truncated is True
    assert media_result.status == "ok"  # entries were found, but the table is incomplete
    assert len(media_result.observations) == 1
    assert [w.operation for w in media_result.warnings] == [
        "walk ipNetToMediaPhysAddress",
        "walk ipNetToMediaNetAddress",
        "walk ipNetToMediaType",
    ]
    assert all("incomplete" in w.detail for w in media_result.warnings)


async def test_unsupported_version_reports_session_error(monkeypatch):
    def _no_engine(*args, **kwargs):
        raise AssertionError("engine must not be created for an unsupported version")

    monkeypatch.setattr(client, "SnmpEngine", _no_engine)

    result = await discover_neighbors(settings(version="3"))

    media_result, physical_result = result.tables
    assert result.snmp_available is False
    assert media_result.status == "error"
    assert [(e.operation, e.status) for e in media_result.errors] == [
        ("session", HealthStatus.UNSUPPORTED_VERSION)
    ]
    assert physical_result.status == "skipped"

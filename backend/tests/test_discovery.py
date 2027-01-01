"""Tests for system/interface discovery with mocked SNMP exchanges (no router)."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from pysnmp.error import PySnmpError
from pysnmp.hlapi.v3arch.asyncio import Integer, ObjectIdentifier, OctetString, TimeTicks
from pysnmp.proto import errind
from pysnmp.proto.rfc1905 import EndOfMibView, NoSuchInstance

from app.adapters.snmp import client
from app.adapters.snmp.client import SnmpSession
from app.adapters.snmp.discovery import INTERFACE_COLUMNS, SYSTEM_OIDS, discover
from app.adapters.snmp.errors import HealthStatus
from app.adapters.snmp.models import DiscoveryResult, InterfaceInfo
from tests.snmp_fakes import batch, error_batch, install_get, install_walk, settings

SYS_OID = dict(SYSTEM_OIDS)
IF_OID = dict(INTERFACE_COLUMNS)

MAC_1 = b"\x00\x11\x22\x33\x44\x55"
MAC_10 = b"\x02\xaa\xbb\xcc\xdd\xee"


def _system_responses() -> dict:
    return {
        SYS_OID["sysDescr"]: OctetString("TP-Link TD-W9950 V1"),
        SYS_OID["sysObjectID"]: ObjectIdentifier("1.3.6.1.4.1.11863.1.1"),
        SYS_OID["sysUpTime"]: TimeTicks(123456),
        SYS_OID["sysName"]: OctetString("HomeNet"),
    }


def _column(resolve_varbind, name: str, rows: dict[int, object]) -> list:
    """One walk batch for a column given {ifIndex: pyasn1 value}."""
    column_oid = IF_OID[name]
    return [
        batch(
            resolve_varbind,
            *((f"{column_oid}.{index}", value) for index, value in rows.items()),
        )
    ]


# --- success cases ---------------------------------------------------------


async def test_discover_system_success(monkeypatch, resolve_varbind):
    get_calls = install_get(monkeypatch, resolve_varbind, _system_responses())
    walk_calls = install_walk(monkeypatch, {})

    result = await discover(settings())

    assert isinstance(result, DiscoveryResult)
    assert (result.host, result.port, result.version) == ("192.0.2.10", 161, "2c")
    assert result.collected_at.utcoffset() == timedelta(0)
    assert result.snmp_available is True
    assert result.complete is True
    assert result.truncated is False
    assert result.warnings == []
    assert result.system is not None
    assert result.system.sys_descr == "TP-Link TD-W9950 V1"
    assert result.system.sys_name == "HomeNet"
    assert result.system.sys_object_id == "1.3.6.1.4.1.11863.1.1"
    assert result.system.sys_uptime_ticks == 123456
    assert result.interfaces == []
    assert result.errors == []
    assert [(o.name, o.oid) for o in result.supported_oids] == list(SYSTEM_OIDS)
    assert [o.name for o in result.unsupported_oids] == [name for name, _ in INTERFACE_COLUMNS]
    assert all(
        o.reason == "agent returned no objects under this OID" for o in result.unsupported_oids
    )
    assert get_calls == [oid for _, oid in SYSTEM_OIDS]
    assert walk_calls == [oid for _, oid in INTERFACE_COLUMNS]


async def test_discover_multiple_interfaces(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, _system_responses())
    columns = {
        IF_OID["ifDescr"]: _column(
            resolve_varbind, "ifDescr", {1: OctetString("eth0"), 2: OctetString("Wireless"), 10: OctetString("ppp0.1")}
        ),
        IF_OID["ifName"]: _column(
            resolve_varbind, "ifName", {1: OctetString("eth0"), 2: OctetString("wlan0")}  # none for index 10
        ),
        IF_OID["ifPhysAddress"]: _column(
            resolve_varbind,
            "ifPhysAddress",
            {1: OctetString(MAC_1), 2: OctetString(b""), 10: OctetString(MAC_10)},
        ),
        IF_OID["ifType"]: _column(
            resolve_varbind, "ifType", {1: Integer(6), 2: Integer(71), 10: Integer(23)}
        ),
        IF_OID["ifAdminStatus"]: _column(
            resolve_varbind, "ifAdminStatus", {1: Integer(1), 2: Integer(1), 10: Integer(2)}
        ),
        IF_OID["ifOperStatus"]: _column(
            resolve_varbind, "ifOperStatus", {1: Integer(1), 2: Integer(2), 10: Integer(2)}
        ),
    }
    walk_calls = install_walk(monkeypatch, columns)

    result = await discover(settings())

    assert result.errors == []
    assert result.snmp_available is True
    assert result.complete is True
    assert result.unsupported_oids == []
    assert len(result.supported_oids) == 4 + 6
    assert walk_calls == [oid for _, oid in INTERFACE_COLUMNS]
    assert result.interfaces == [
        InterfaceInfo(
            index=1,
            if_descr="eth0",
            if_name="eth0",
            if_phys_address="00:11:22:33:44:55",
            if_type=6,
            if_admin_status=1,
            if_oper_status=1,
        ),
        InterfaceInfo(
            index=2,
            if_descr="Wireless",
            if_name="wlan0",
            if_phys_address=None,  # agent returned an empty address: not fabricated
            if_type=71,
            if_admin_status=1,
            if_oper_status=2,
        ),
        InterfaceInfo(
            index=10,  # original ifIndex preserved, not renumbered
            if_descr="ppp0.1",
            if_name=None,  # no ifName row for this index
            if_phys_address="02:aa:bb:cc:dd:ee",
            if_type=23,
            if_admin_status=2,
            if_oper_status=2,
        ),
    ]


async def test_discover_empty_interface_table(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, _system_responses())
    install_walk(monkeypatch, {})

    result = await discover(settings())

    assert result.snmp_available is True
    assert result.complete is True
    assert result.interfaces == []
    assert result.errors == []
    assert [o.name for o in result.unsupported_oids] == [name for name, _ in INTERFACE_COLUMNS]
    assert {o.name for o in result.supported_oids} == {name for name, _ in SYSTEM_OIDS}


async def test_discover_result_serializes_to_json(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, _system_responses())
    install_walk(monkeypatch, {})

    result = await discover(settings())

    payload = json.loads(result.model_dump_json())
    assert set(payload) == {
        "host",
        "port",
        "version",
        "collected_at",
        "snmp_available",
        "complete",
        "truncated",
        "warnings",
        "system",
        "interfaces",
        "supported_oids",
        "unsupported_oids",
        "errors",
    }
    assert payload["complete"] is True
    assert payload["system"]["sys_descr"] == "TP-Link TD-W9950 V1"
    assert "s3cret-community" not in result.model_dump_json()


# --- incomplete results: truncation ---------------------------------------


async def test_discover_reports_truncated_walk_as_incomplete(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, _system_responses())
    # Shrink the walk cap so the fake agent's 3 rows exceed it.
    real_walk = SnmpSession.walk

    async def limited_walk(self, oid, **kwargs):
        return await real_walk(self, oid, max_rows=2, **kwargs)

    monkeypatch.setattr(SnmpSession, "walk", limited_walk)
    install_walk(
        monkeypatch,
        {
            IF_OID["ifDescr"]: _column(
                resolve_varbind,
                "ifDescr",
                {1: OctetString("eth0"), 2: OctetString("wlan0"), 3: OctetString("ppp0")},
            ),
            IF_OID["ifType"]: _column(
                resolve_varbind, "ifType", {1: Integer(6), 2: Integer(71), 3: Integer(23)}
            ),
        },
    )

    result = await discover(settings())

    assert result.truncated is True
    assert result.complete is False
    assert result.errors == []
    assert [i.index for i in result.interfaces] == [1, 2]  # only rows actually collected
    assert [w.operation for w in result.warnings] == ["walk ifDescr", "walk ifType"]
    assert {w.oid for w in result.warnings} == {IF_OID["ifDescr"], IF_OID["ifType"]}
    assert all("2 rows" in w.detail and "incomplete" in w.detail for w in result.warnings)
    assert {"ifDescr", "ifType"} <= {o.name for o in result.supported_oids}
    assert {o.name for o in result.unsupported_oids} == {
        "ifPhysAddress",
        "ifAdminStatus",
        "ifOperStatus",
        "ifName",
    }


# --- partial OID support ---------------------------------------------------


async def test_discover_unsupported_individual_oids_do_not_fail_discovery(monkeypatch, resolve_varbind):
    responses = _system_responses()
    # v2c: agent answers, but reports the scalar does not exist.
    responses[SYS_OID["sysName"]] = (
        None,
        0,
        0,
        (resolve_varbind(SYS_OID["sysName"], NoSuchInstance("")),),
    )
    install_get(monkeypatch, resolve_varbind, responses)
    columns = {
        IF_OID["ifDescr"]: _column(resolve_varbind, "ifDescr", {1: OctetString("eth0")}),
        IF_OID["ifType"]: _column(resolve_varbind, "ifType", {1: Integer(6)}),
        IF_OID["ifPhysAddress"]: _column(resolve_varbind, "ifPhysAddress", {1: OctetString(MAC_1)}),
        IF_OID["ifAdminStatus"]: _column(resolve_varbind, "ifAdminStatus", {1: Integer(1)}),
        IF_OID["ifOperStatus"]: _column(resolve_varbind, "ifOperStatus", {1: Integer(1)}),
        # ifName omitted: agent does not implement ifXTable
    }
    install_walk(monkeypatch, columns)

    result = await discover(settings())

    assert result.errors == []
    assert result.snmp_available is True
    assert result.complete is True
    assert result.system is not None
    assert result.system.sys_descr == "TP-Link TD-W9950 V1"
    assert result.system.sys_name is None
    unsupported = {o.name: o for o in result.unsupported_oids}
    assert set(unsupported) == {"sysName", "ifName"}
    assert unsupported["sysName"].oid == SYS_OID["sysName"]
    assert "not available" in unsupported["sysName"].reason
    assert unsupported["ifName"].oid == IF_OID["ifName"]
    assert unsupported["ifName"].reason == "agent returned no objects under this OID"
    assert {o.name for o in result.supported_oids} == {
        "sysDescr",
        "sysObjectID",
        "sysUpTime",
        "ifDescr",
        "ifType",
        "ifPhysAddress",
        "ifAdminStatus",
        "ifOperStatus",
    }
    assert result.interfaces == [
        InterfaceInfo(
            index=1,
            if_descr="eth0",
            if_name=None,
            if_phys_address="00:11:22:33:44:55",
            if_type=6,
            if_admin_status=1,
            if_oper_status=1,
        )
    ]


async def test_discover_v1_uses_getnext_and_reports_no_such_name(monkeypatch, resolve_varbind):
    responses = _system_responses()
    responses[SYS_OID["sysObjectID"]] = (None, 2, 1, ())  # SNMPv1 noSuchName
    get_calls = install_get(monkeypatch, resolve_varbind, responses)
    columns = {oid: [] for _, oid in INTERFACE_COLUMNS}
    columns[IF_OID["ifDescr"]] = _column(resolve_varbind, "ifDescr", {1: OctetString("eth0")})
    columns[IF_OID["ifName"]] = [(None, 2, 1, ())]  # missing ifXTable column reported as noSuchName
    walk_calls = install_walk(monkeypatch, columns, version="1")

    result = await discover(settings(version="1"))

    assert result.version == "1"
    assert result.errors == []
    assert result.snmp_available is True
    assert result.complete is True
    assert get_calls == [oid for _, oid in SYSTEM_OIDS]
    assert walk_calls == [oid for _, oid in INTERFACE_COLUMNS]
    unsupported = {o.name: o.reason for o in result.unsupported_oids}
    assert unsupported["sysObjectID"] == "agent returned error-status noSuchName(2) at index 1"
    assert unsupported["ifName"] == "agent returned no objects under this OID"
    assert set(unsupported) == {
        "sysObjectID",
        "ifType",
        "ifPhysAddress",
        "ifAdminStatus",
        "ifOperStatus",
        "ifName",
    }
    assert result.system is not None
    assert result.system.sys_object_id is None
    assert result.system.sys_descr == "TP-Link TD-W9950 V1"
    assert result.interfaces == [InterfaceInfo(index=1, if_descr="eth0")]


async def test_discover_ignores_out_of_subtree_rows_and_stops_at_end_of_mib(
    monkeypatch, resolve_varbind
):
    install_get(monkeypatch, resolve_varbind, _system_responses())
    columns = {
        IF_OID["ifDescr"]: [
            batch(
                resolve_varbind,
                (f"{IF_OID['ifDescr']}.1", OctetString("eth0")),
                (f"{IF_OID['ifType']}.1", Integer(6)),  # outside the ifDescr subtree
                (f"{IF_OID['ifDescr']}.2", OctetString("must-not-appear")),
            )
        ],
        IF_OID["ifType"]: [
            batch(
                resolve_varbind,
                (f"{IF_OID['ifType']}.1", Integer(6)),
                (f"{IF_OID['ifType']}.2", EndOfMibView("")),
            )
        ],
    }
    install_walk(monkeypatch, columns)

    result = await discover(settings())

    assert result.interfaces == [InterfaceInfo(index=1, if_descr="eth0", if_type=6)]
    assert {o.name for o in result.unsupported_oids} == {
        "ifPhysAddress",
        "ifAdminStatus",
        "ifOperStatus",
        "ifName",
    }
    assert result.errors == []
    assert result.truncated is False


# --- failure handling ------------------------------------------------------


async def test_discover_timeout_during_system_discovery(monkeypatch, resolve_varbind):
    timeout = error_batch(errind.RequestTimedOut())
    get_calls = install_get(
        monkeypatch, resolve_varbind, {oid: timeout for _, oid in SYSTEM_OIDS}
    )
    walk_calls = install_walk(monkeypatch, {})

    result = await discover(settings())

    assert result.snmp_available is False
    assert result.complete is False
    assert result.system is None
    assert result.interfaces == []
    assert result.supported_oids == []
    assert result.unsupported_oids == []  # a timeout is not an unsupported OID
    assert get_calls == [SYS_OID["sysDescr"]]  # stops after the first fatal timeout
    assert walk_calls == []  # no walks against a silent agent
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.operation, error.oid) == ("get sysDescr", SYS_OID["sysDescr"])
    assert error.status is HealthStatus.TIMEOUT
    assert "cannot distinguish" in error.detail


async def test_discover_timeout_during_interface_walk(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, _system_responses())
    walk_calls = install_walk(
        monkeypatch, {IF_OID["ifDescr"]: [error_batch(errind.RequestTimedOut())]}
    )

    result = await discover(settings())

    assert result.snmp_available is True
    assert result.complete is False
    assert result.system is not None
    assert result.interfaces == []
    assert result.unsupported_oids == []  # timeout must not be reported as unsupported OID
    assert walk_calls == [IF_OID["ifDescr"]]  # remaining columns are not attempted
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.operation, error.oid) == ("walk ifDescr", IF_OID["ifDescr"])
    assert error.status is HealthStatus.TIMEOUT
    assert {o.name for o in result.supported_oids} == {name for name, _ in SYSTEM_OIDS}


async def test_discover_partial_interfaces_after_mid_walk_failure(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, _system_responses())
    columns = {
        IF_OID["ifDescr"]: _column(resolve_varbind, "ifDescr", {1: OctetString("eth0")}),
        IF_OID["ifType"]: [error_batch(errind.RequestTimedOut())],
    }
    walk_calls = install_walk(monkeypatch, columns)

    result = await discover(settings())

    assert result.complete is False
    assert result.interfaces == [InterfaceInfo(index=1, if_descr="eth0")]
    assert walk_calls == [IF_OID["ifDescr"], IF_OID["ifType"]]
    assert [e.operation for e in result.errors] == ["walk ifType"]
    assert {o.name for o in result.supported_oids} == {
        "sysDescr",
        "sysObjectID",
        "sysUpTime",
        "sysName",
        "ifDescr",
    }
    assert result.unsupported_oids == []


async def test_discover_unsupported_version_reports_session_error(monkeypatch):
    def _no_engine(*args, **kwargs):
        raise AssertionError("no engine may be created for an unsupported version")

    monkeypatch.setattr(client, "SnmpEngine", _no_engine)

    result = await discover(settings(version="3"))

    assert result.version == "3"
    assert result.snmp_available is False
    assert result.complete is False
    assert result.system is None
    assert result.interfaces == []
    assert result.supported_oids == []
    assert result.unsupported_oids == []
    assert len(result.errors) == 1
    assert result.errors[0].operation == "session"
    assert result.errors[0].status is HealthStatus.UNSUPPORTED_VERSION
    assert "'3' is not supported" in result.errors[0].detail


async def test_discover_transport_failure_is_network_error_and_hides_community(
    monkeypatch, resolve_varbind
):
    failure = PySnmpError("Bad IPv4/UDP transport address router.invalid@161")
    get_calls = install_get(
        monkeypatch, resolve_varbind, {oid: failure for _, oid in SYSTEM_OIDS}
    )
    walk_calls = install_walk(monkeypatch, {})

    result = await discover(settings(community="never-leak-this"))

    assert result.snmp_available is False
    assert result.complete is False
    assert result.system is None
    assert get_calls == [SYS_OID["sysDescr"]]
    assert walk_calls == []
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.operation, error.oid) == ("get sysDescr", SYS_OID["sysDescr"])
    assert error.status is HealthStatus.NETWORK_ERROR
    assert "SNMP transport failure" in error.detail
    assert "router.invalid@161" in error.detail
    assert "never-leak-this" not in result.model_dump_json()


async def test_discover_unexpected_exception_does_not_swallow_programming_errors(monkeypatch):
    # Only SnmpError is converted into result fields; real bugs must surface.
    async def broken_get_cmd(*args, **kwargs):
        raise TypeError("unexpected bug")

    monkeypatch.setattr(client, "get_cmd", broken_get_cmd)

    with pytest.raises(TypeError, match="unexpected bug"):
        await discover(settings())

"""Collector orchestration tests: mocked SNMP exchanges, fixed clock, no network/router."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from pysnmp.hlapi.v3arch.asyncio import Counter64, Integer, ObjectIdentifier, OctetString, TimeTicks
from pysnmp.proto import errind
from pysnmp.proto.rfc1905 import NoSuchInstance

from app.adapters.base import MeasurementScope
from app.adapters.snmp.client import SYS_DESCR_OID, SYS_UPTIME_OID, SnmpSession
from app.adapters.snmp.discovery import INTERFACE_COLUMNS, SYSTEM_OIDS
from app.adapters.snmp.errors import HealthStatus
from app.adapters.snmp.traffic import IN_COUNTERS, OUT_COUNTERS
from app.core.config import SnmpSettings
from app.core.gateway import GatewayCandidate, GatewayDetectionError, GatewayInfo
from app.core.traffic import DeltaStatus
from app.schemas.collector import CollectorResult
from app.services.collector import Collector, validate_poll_interval
from tests.snmp_fakes import batch, error_batch, install_get, install_walk, settings

SYS_OID = dict(SYSTEM_OIDS)
IF_OID = dict(INTERFACE_COLUMNS)
HC_IN = IN_COUNTERS[0].oid
IN_32 = IN_COUNTERS[1].oid
HC_OUT = OUT_COUNTERS[0].oid
OUT_32 = OUT_COUNTERS[1].oid

GATEWAY_IP = "192.0.2.1"
SNMP_HOST = "198.51.100.7"  # deliberately different from the detected gateway
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


# --- helpers ---------------------------------------------------------------


class _Clock:
    """Deterministic clock returning the given instants in order (last one repeats)."""

    def __init__(self, *moments: datetime) -> None:
        self._moments = list(moments)
        self._index = 0

    def __call__(self) -> datetime:
        moment = self._moments[min(self._index, len(self._moments) - 1)]
        self._index += 1
        return moment


def _gateway_info() -> GatewayInfo:
    return GatewayInfo(
        gateway=GATEWAY_IP,
        interface="192.0.2.100",
        metric=25,
        source="windows-route-print",
        candidates=(
            GatewayCandidate(gateway=None, interface="10.173.251.187", metric=1, is_on_link=True),
            GatewayCandidate(gateway=GATEWAY_IP, interface="192.0.2.100", metric=25),
        ),
    )


def _collector(*, clock=None, settings_loader=None, gateway_detector=None) -> Collector:
    return Collector(
        gateway_detector=gateway_detector or _gateway_info,
        settings_loader=settings_loader or (lambda: settings(host=SNMP_HOST)),
        clock=clock or (lambda: T0),
    )


def _system_responses() -> dict:
    return {
        SYS_OID["sysDescr"]: OctetString("TP-Link TD-W9950 V1"),
        SYS_OID["sysObjectID"]: ObjectIdentifier("1.3.6.1.4.1.11863.1.1"),
        SYS_OID["sysUpTime"]: TimeTicks(123456),
        SYS_OID["sysName"]: OctetString("HomeNet"),
    }


def _column(resolve_varbind, column_oid: str, rows: dict[int, object]) -> list:
    return [
        batch(resolve_varbind, *((f"{column_oid}.{index}", value) for index, value in rows.items()))
    ]


def _interface_columns(resolve_varbind) -> dict:
    return {
        IF_OID["ifDescr"]: _column(
            resolve_varbind, IF_OID["ifDescr"], {1: OctetString("eth0"), 2: OctetString("wlan0")}
        ),
        IF_OID["ifType"]: _column(
            resolve_varbind, IF_OID["ifType"], {1: Integer(6), 2: Integer(71)}
        ),
        IF_OID["ifPhysAddress"]: _column(
            resolve_varbind,
            IF_OID["ifPhysAddress"],
            {1: OctetString(b"\x00\x11\x22\x33\x44\x55"), 2: OctetString(b"\x02\xaa\xbb\xcc\xdd\xee")},
        ),
        IF_OID["ifAdminStatus"]: _column(
            resolve_varbind, IF_OID["ifAdminStatus"], {1: Integer(1), 2: Integer(1)}
        ),
        IF_OID["ifOperStatus"]: _column(
            resolve_varbind, IF_OID["ifOperStatus"], {1: Integer(1), 2: Integer(1)}
        ),
        IF_OID["ifName"]: _column(
            resolve_varbind, IF_OID["ifName"], {1: OctetString("eth0"), 2: OctetString("wlan0")}
        ),
    }


def _counter_columns(resolve_varbind, in_values: dict[int, int], out_values: dict[int, int]) -> dict:
    """64-bit counters as ifHCInOctets / ifHCOutOctets; 32-bit fallback columns stay empty."""
    return {
        HC_IN: _column(resolve_varbind, HC_IN, {i: Counter64(v) for i, v in in_values.items()}),
        HC_OUT: _column(resolve_varbind, HC_OUT, {i: Counter64(v) for i, v in out_values.items()}),
    }


def _install_full_snmp(
    monkeypatch, resolve_varbind, *, get_responses=None, columns=None, targets_seen=None
):
    responses = _system_responses()
    if get_responses:
        responses.update(get_responses)
    get_calls = install_get(monkeypatch, resolve_varbind, responses, targets_seen=targets_seen)
    walk_calls = install_walk(monkeypatch, columns or {}, targets_seen=targets_seen)
    return get_calls, walk_calls


# --- end-to-end success ----------------------------------------------------


async def test_collect_end_to_end_success(monkeypatch, resolve_varbind):
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(
            resolve_varbind, {1: 1_000_000_000_123, 2: 500}, {1: 2_000_000_000_456, 2: 700}
        ),
    }
    get_calls, walk_calls = _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)

    result = await _collector().collect()

    assert isinstance(result, CollectorResult)
    assert result.schema_version == "1"
    assert result.collected_at == T0

    # Gateway is reported as detected; SNMP used the configured host instead.
    assert result.gateway is not None
    assert result.gateway.address == GATEWAY_IP
    assert result.gateway.interface == "192.0.2.100"
    assert result.gateway.metric == 25
    assert result.gateway.source == "windows-route-print"
    assert [(c.gateway, c.is_on_link) for c in result.gateway.candidates] == [
        (None, True),
        (GATEWAY_IP, False),
    ]
    assert (result.snmp.host, result.snmp.port, result.snmp.version) == (SNMP_HOST, 161, "2c")
    assert result.snmp.host != result.gateway.address
    assert result.snmp.available is True
    assert result.snmp.status is HealthStatus.OK

    assert result.system is not None
    assert result.system.sys_descr == "TP-Link TD-W9950 V1"
    assert result.system.sys_name == "HomeNet"
    assert result.system.sys_object_id == "1.3.6.1.4.1.11863.1.1"
    assert result.system.sys_uptime_ticks == 123456

    assert [item.index for item in result.interfaces] == [1, 2]
    first, second = result.interfaces
    assert (
        first.if_descr,
        first.if_name,
        first.if_phys_address,
        first.if_type,
        first.if_admin_status,
        first.if_oper_status,
    ) == ("eth0", "eth0", "00:11:22:33:44:55", 6, 1, 1)
    assert second.if_descr == "wlan0"
    assert second.if_name == "wlan0"
    assert second.if_phys_address == "02:aa:bb:cc:dd:ee"

    assert first.traffic is not None
    assert first.traffic.in_octets.name == "ifHCInOctets"
    assert first.traffic.in_octets.oid == f"{HC_IN}.1"
    assert first.traffic.in_octets.value == 1_000_000_000_123
    assert first.traffic.in_octets.width == 64
    assert first.traffic.in_octets.measurement_scope is MeasurementScope.INTERFACE
    assert first.traffic.in_octets.source == "IF-MIB"
    assert first.traffic.out_octets.value == 2_000_000_000_456
    assert second.traffic.in_octets.value == 500
    assert second.traffic.out_octets.value == 700
    assert first.delta is None  # single collection: no previous sample, no deltas
    assert second.delta is None

    assert result.capabilities.interface_traffic is True
    assert result.capabilities.counter64 is True
    assert result.capabilities.counter32_fallback is False
    assert result.capabilities.per_device_traffic is False
    assert result.capabilities.measurement_scope is MeasurementScope.INTERFACE

    assert result.traffic.measurement_scope is MeasurementScope.INTERFACE
    assert result.traffic.adapter == "snmp-if-mib"
    assert result.traffic.source == "IF-MIB"
    assert result.traffic.per_device_traffic is False
    assert result.traffic.interface_counters_collected is True
    assert result.traffic.deltas_computed is False
    assert result.traffic.previous_collection_at is None
    assert result.traffic.elapsed_seconds is None
    assert result.traffic.reboot_detected is False

    assert [item.name for item in result.unsupported_oids] == ["ifInOctets", "ifOutOctets"]
    assert result.truncated is False
    assert result.warnings == []
    assert result.errors == []
    assert result.complete is True

    # Health check (sysDescr) + discovery (4 system GETs, 6 walks) + traffic (4 walks, uptime GET).
    assert get_calls.count(SYS_DESCR_OID) == 2
    assert get_calls[-1] == SYS_UPTIME_OID
    assert walk_calls[:6] == [oid for _, oid in INTERFACE_COLUMNS]
    assert walk_calls[6:] == [HC_IN, IN_32, HC_OUT, OUT_32]


async def test_result_json_is_stable_and_secret_free(monkeypatch, resolve_varbind):
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(
            resolve_varbind, {1: 1_000_000_000_123, 2: 500}, {1: 2_000_000_000_456, 2: 700}
        ),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)
    collector = _collector(settings_loader=lambda: settings(host=SNMP_HOST, community="never-leak-this"))

    result = await collector.collect()
    dumped = result.model_dump_json()
    payload = json.loads(dumped)

    assert list(payload) == [
        "schema_version",
        "collected_at",
        "gateway",
        "snmp",
        "system",
        "interfaces",
        "capabilities",
        "traffic",
        "unsupported_oids",
        "truncated",
        "warnings",
        "errors",
        "complete",
    ]
    assert payload["schema_version"] == "1"
    assert payload["gateway"]["address"] == GATEWAY_IP
    assert payload["snmp"] == {
        "host": SNMP_HOST,
        "port": 161,
        "version": "2c",
        "available": True,
        "status": "ok",
    }
    interface = payload["interfaces"][0]
    assert list(interface) == [
        "index",
        "if_descr",
        "if_name",
        "if_phys_address",
        "if_type",
        "if_admin_status",
        "if_oper_status",
        "traffic",
        "delta",
    ]
    assert interface["traffic"]["in_octets"] == {
        "name": "ifHCInOctets",
        "oid": f"{HC_IN}.1",
        "value": 1_000_000_000_123,
        "width": 64,
        "measurement_scope": "interface",
        "source": "IF-MIB",
    }
    assert interface["delta"] is None
    assert payload["capabilities"]["per_device_traffic"] is False
    assert payload["capabilities"]["measurement_scope"] == "interface"
    assert payload["traffic"]["per_device_traffic"] is False
    assert payload["complete"] is True
    # Direction is not identified, so no download/upload labels; no credentials anywhere.
    assert "download" not in dumped.lower()
    assert "upload" not in dumped.lower()
    assert "never-leak-this" not in dumped


async def test_snmp_requests_always_target_the_configured_host_not_the_gateway(
    monkeypatch, resolve_varbind
):
    targets_seen: list = []
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 100}, {1: 200}),
    }
    _install_full_snmp(
        monkeypatch, resolve_varbind, columns=columns, targets_seen=targets_seen
    )

    result = await _collector().collect()

    assert result.gateway.address == GATEWAY_IP
    assert result.snmp.host == SNMP_HOST
    assert targets_seen  # health check, discovery and traffic all used a transport target
    assert set(targets_seen) == {(SNMP_HOST, 161)}
    assert all(host != GATEWAY_IP for host, _ in targets_seen)


# --- partial failures ------------------------------------------------------


async def test_gateway_detected_but_snmp_unavailable(monkeypatch, resolve_varbind):
    timeout = error_batch(errind.RequestTimedOut())
    get_calls = install_get(monkeypatch, resolve_varbind, {SYS_DESCR_OID: timeout})
    walk_calls = install_walk(monkeypatch, {})

    result = await _collector().collect()

    assert result.gateway is not None and result.gateway.address == GATEWAY_IP
    assert result.snmp.host == SNMP_HOST
    assert result.snmp.available is False
    assert result.snmp.status is HealthStatus.TIMEOUT
    assert result.system is None
    assert result.interfaces == []
    assert result.capabilities.interface_traffic is False
    assert result.capabilities.per_device_traffic is False
    assert result.traffic.interface_counters_collected is False
    assert result.traffic.deltas_computed is False
    assert result.truncated is False
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.stage, error.operation, error.status) == ("snmp_health", "health_check", "timeout")
    assert "cannot distinguish" in error.detail
    assert result.complete is False
    assert get_calls == [SYS_DESCR_OID]  # stopped right after the health check
    assert walk_calls == []

    payload = json.loads(result.model_dump_json())
    assert payload["gateway"]["address"] == GATEWAY_IP  # SNMP failure did not erase the gateway
    assert payload["snmp"]["available"] is False
    assert payload["complete"] is False


async def test_gateway_failure_does_not_block_snmp_collection(monkeypatch, resolve_varbind):
    def failing_gateway() -> GatewayInfo:
        raise GatewayDetectionError("no IPv4 default route found")

    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 100}, {1: 200}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)

    result = await _collector(gateway_detector=failing_gateway).collect()

    assert result.gateway is None
    assert result.snmp.available is True
    assert result.system is not None
    assert [item.index for item in result.interfaces] == [1, 2]
    assert result.capabilities.interface_traffic is True
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.stage, error.operation, error.status) == (
        "gateway",
        "detect_default_gateway",
        "gateway_detection_failed",
    )
    assert "no IPv4 default route found" in error.detail
    assert result.complete is False


async def test_missing_snmp_configuration_reports_clear_error(monkeypatch):
    def missing_config() -> SnmpSettings:
        return SnmpSettings.model_validate({})

    get_calls = install_get(monkeypatch, None, {})
    walk_calls = install_walk(monkeypatch, {})

    result = await _collector(settings_loader=missing_config).collect()

    assert result.gateway is not None and result.gateway.address == GATEWAY_IP
    assert result.snmp.host is None
    assert result.snmp.port is None
    assert result.snmp.version is None
    assert result.snmp.available is False
    assert result.snmp.status is None
    assert result.system is None
    assert result.interfaces == []
    assert result.capabilities.interface_traffic is False
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.stage, error.operation, error.status) == (
        "config",
        "load_snmp_settings",
        "configuration_error",
    )
    for env_name in ("HOMENET_SNMP_HOST", "HOMENET_SNMP_VERSION", "HOMENET_SNMP_COMMUNITY"):
        assert env_name in error.detail
    assert get_calls == []
    assert walk_calls == []  # nothing is sent without configuration
    assert result.complete is False


async def test_invalid_snmp_configuration_never_leaks_secret_values(monkeypatch):
    def invalid_config() -> SnmpSettings:
        return SnmpSettings.model_validate(
            {"host": SNMP_HOST, "version": "2c", "community": "never-leak-this", "port": "not-a-port"}
        )

    result = await _collector(settings_loader=invalid_config).collect()

    error = result.errors[0]
    assert error.stage == "config"
    assert "HOMENET_SNMP_PORT" in error.detail
    assert "never-leak-this" not in result.model_dump_json()
    assert "never-leak-this" not in str(error.detail)
    assert result.snmp.available is False
    assert result.complete is False


async def test_collect_with_partial_discovery_and_traffic(monkeypatch, resolve_varbind):
    responses = _system_responses()
    responses[SYS_OID["sysName"]] = (
        None,
        0,
        0,
        (resolve_varbind(SYS_OID["sysName"], NoSuchInstance("")),),
    )
    columns = _interface_columns(resolve_varbind)
    del columns[IF_OID["ifName"]]  # ifXTable column not implemented by the agent
    columns[HC_IN] = _column(
        resolve_varbind, HC_IN, {1: Counter64(1000), 2: Counter64(2000)}
    )
    # no outbound counter columns at all
    install_get(monkeypatch, resolve_varbind, responses)
    install_walk(monkeypatch, columns)

    result = await _collector().collect()

    assert result.errors == []
    assert result.warnings == []
    assert result.complete is True
    assert result.snmp.available is True
    assert result.system is not None
    assert result.system.sys_descr == "TP-Link TD-W9950 V1"
    assert result.system.sys_name is None

    by_index = {item.index: item for item in result.interfaces}
    assert set(by_index) == {1, 2}
    assert by_index[1].if_name is None
    assert by_index[1].if_descr == "eth0"
    assert by_index[1].traffic is not None
    assert by_index[1].traffic.in_octets.value == 1000
    assert by_index[1].traffic.out_octets is None
    assert by_index[2].traffic.in_octets.value == 2000
    assert by_index[2].traffic.out_octets is None

    assert result.capabilities.interface_traffic is True
    assert result.capabilities.counter64 is True
    assert result.capabilities.counter32_fallback is False
    assert {(item.name, item.oid) for item in result.unsupported_oids} == {
        ("sysName", SYS_OID["sysName"]),
        ("ifName", IF_OID["ifName"]),
        ("ifInOctets", IN_32),
        ("ifOutOctets", OUT_32),
        ("ifHCOutOctets", HC_OUT),
    }
    assert result.truncated is False
    assert result.traffic.interface_counters_collected is True
    assert result.traffic.deltas_computed is False


async def test_collect_with_partial_traffic_failure(monkeypatch, resolve_varbind):
    columns = {
        **_interface_columns(resolve_varbind),
        HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(1000), 2: Counter64(2000)}),
        HC_OUT: [error_batch(errind.RequestTimedOut())],  # outbound walk times out
    }
    get_calls, walk_calls = _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)

    result = await _collector().collect()

    assert result.gateway is not None and result.gateway.address == GATEWAY_IP
    assert result.system is not None
    assert [item.index for item in result.interfaces] == [1, 2]  # discovery metadata kept
    for item in result.interfaces:
        assert item.if_descr is not None
        assert item.traffic is not None
        assert item.traffic.in_octets is not None
        assert item.traffic.out_octets is None  # not fabricated

    assert [(e.stage, e.operation, e.status) for e in result.errors] == [
        ("traffic", "walk ifHCOutOctets", "timeout")
    ]
    assert walk_calls[-1] == HC_OUT
    assert OUT_32 not in walk_calls  # stopped after the fatal timeout
    assert get_calls.count(SYS_UPTIME_OID) == 1  # discovery only; traffic skipped its uptime GET
    assert result.capabilities.interface_traffic is True
    assert result.capabilities.counter64 is True
    assert result.capabilities.counter32_fallback is False
    assert result.traffic.interface_counters_collected is True
    assert result.truncated is False
    assert result.complete is False


async def test_collect_flags_truncated_discovery_and_traffic(monkeypatch, resolve_varbind):
    real_walk = SnmpSession.walk

    async def limited_walk(self, oid, **kwargs):
        return await real_walk(self, oid, max_rows=2, **kwargs)

    monkeypatch.setattr(SnmpSession, "walk", limited_walk)
    columns = {
        **_interface_columns(resolve_varbind),
        IF_OID["ifDescr"]: _column(
            resolve_varbind,
            IF_OID["ifDescr"],
            {1: OctetString("eth0"), 2: OctetString("wlan0"), 3: OctetString("ppp0")},
        ),
        **_counter_columns(resolve_varbind, {1: 10, 2: 20, 3: 30}, {1: 1, 2: 2}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)

    result = await _collector().collect()

    assert result.truncated is True
    assert result.complete is False
    assert result.errors == []
    assert [(w.stage, w.operation) for w in result.warnings] == [
        ("discovery", "walk ifDescr"),
        ("traffic", "walk ifHCInOctets"),
    ]
    assert all("incomplete" in w.detail for w in result.warnings)
    assert result.warnings[0].oid == IF_OID["ifDescr"]
    assert result.warnings[1].oid == HC_IN
    assert [item.index for item in result.interfaces] == [1, 2]  # only rows actually collected
    assert result.capabilities.counter64 is True
    assert result.interfaces[0].traffic.in_octets.value == 10
    assert result.interfaces[1].traffic.in_octets.value == 20

    payload = json.loads(result.model_dump_json())
    assert payload["truncated"] is True
    assert payload["complete"] is False
    assert payload["warnings"][0]["stage"] == "discovery"


async def test_health_check_unsupported_sysdescr_does_not_block_discovery(
    monkeypatch, resolve_varbind
):
    responses = _system_responses()
    responses[SYS_OID["sysDescr"]] = (
        None,
        0,
        0,
        (resolve_varbind(SYS_OID["sysDescr"], NoSuchInstance("")),),
    )
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 100}, {1: 200}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, get_responses=responses, columns=columns)

    result = await _collector().collect()

    assert result.snmp.status is HealthStatus.UNSUPPORTED_OID
    assert result.snmp.available is True
    assert result.errors == []
    assert result.system is not None
    assert result.system.sys_descr is None
    assert result.system.sys_name == "HomeNet"
    assert [item.index for item in result.interfaces] == [1, 2]
    assert result.complete is True
    pairs = [(item.name, item.oid) for item in result.unsupported_oids]
    assert ("sysDescr", SYS_OID["sysDescr"]) in pairs
    assert pairs.count(("sysDescr", SYS_OID["sysDescr"])) == 1  # merged, not duplicated


# --- polling and deltas ----------------------------------------------------


async def test_polling_retains_previous_sample_and_computes_deltas(monkeypatch, resolve_varbind):
    clock = _Clock(T0, T0 + timedelta(seconds=10))
    collector = _collector(clock=clock)
    base = _interface_columns(resolve_varbind)

    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        get_responses={SYS_UPTIME_OID: TimeTicks(5000)},
        columns={**base, **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000})},
    )
    first = await collector.collect()

    assert first.traffic.deltas_computed is False
    assert first.traffic.previous_collection_at is None
    assert first.traffic.elapsed_seconds is None
    assert first.interfaces[0].delta is None
    assert first.interfaces[0].traffic.in_octets.value == 1000  # raw counter

    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        get_responses={SYS_UPTIME_OID: TimeTicks(6000)},
        columns={**base, **_counter_columns(resolve_varbind, {1: 3000}, {1: 2500})},
    )
    second = await collector.collect()

    interface = second.interfaces[0]
    assert interface.traffic.in_octets.value == 3000  # raw cumulative counter
    assert interface.traffic.out_octets.value == 2500
    delta = interface.delta
    assert delta is not None
    assert delta.target_id == "interface:1"
    assert delta.scope is MeasurementScope.INTERFACE
    assert delta.previous_timestamp == T0
    assert delta.current_timestamp == T0 + timedelta(seconds=10)
    assert delta.elapsed_seconds == 10.0
    assert delta.reboot_detected is False
    assert delta.in_delta.status is DeltaStatus.NORMAL
    assert delta.in_delta.previous_value == 1000
    assert delta.in_delta.current_value == 3000
    assert delta.in_delta.bytes == 2000  # calculated delta, distinct from the raw 3000
    assert delta.in_delta.bytes_per_second == 200.0
    assert delta.out_delta.status is DeltaStatus.NORMAL
    assert delta.out_delta.bytes == 500
    assert delta.out_delta.bytes_per_second == 50.0

    assert second.traffic.deltas_computed is True
    assert second.traffic.previous_collection_at == T0
    assert second.traffic.elapsed_seconds == 10.0
    assert second.traffic.reboot_detected is False
    # Interface 2 was discovered but had no counters in either pass: no traffic, no delta.
    assert second.interfaces[1].traffic is None
    assert second.interfaces[1].delta is None

    payload = json.loads(second.model_dump_json())
    assert payload["interfaces"][0]["traffic"]["in_octets"]["value"] == 3000
    assert payload["interfaces"][0]["delta"]["in_delta"]["bytes"] == 2000
    assert payload["interfaces"][0]["delta"]["in_delta"]["bytes_per_second"] == 200.0
    assert payload["interfaces"][1]["delta"] is None
    assert payload["traffic"]["deltas_computed"] is True


async def test_polling_after_simulated_reboot_reports_reset_not_delta(monkeypatch, resolve_varbind):
    clock = _Clock(T0, T0 + timedelta(seconds=10), T0 + timedelta(seconds=20))
    collector = _collector(clock=clock)
    base = _interface_columns(resolve_varbind)

    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        get_responses={SYS_UPTIME_OID: TimeTicks(900_000)},
        columns={**base, **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000})},
    )
    await collector.collect()

    # Reboot: sysUpTime restarted and counters restarted, already grown ABOVE the previous
    # readings, so a naive numeric comparison would report a huge, misleading delta.
    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        get_responses={SYS_UPTIME_OID: TimeTicks(300)},
        columns={**base, **_counter_columns(resolve_varbind, {1: 5000}, {1: 7000})},
    )
    rebooted = await collector.collect()

    assert rebooted.traffic.reboot_detected is True
    assert rebooted.traffic.deltas_computed is True
    delta = rebooted.interfaces[0].delta
    assert delta is not None
    assert delta.reboot_detected is True
    assert delta.elapsed_seconds == 10.0
    for direction in (delta.in_delta, delta.out_delta):
        assert direction.status is DeltaStatus.RESET
        assert direction.bytes is None
        assert direction.bytes_per_second is None
        assert "reboot" in direction.detail
    assert rebooted.interfaces[0].traffic.in_octets.value == 5000  # raw counters still reported

    # The post-reboot pass became the new baseline, so normal deltas resume afterwards.
    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        get_responses={SYS_UPTIME_OID: TimeTicks(500)},
        columns={**base, **_counter_columns(resolve_varbind, {1: 6000}, {1: 8000})},
    )
    after = await collector.collect()

    assert after.traffic.reboot_detected is False
    delta_after = after.interfaces[0].delta
    assert delta_after is not None
    assert delta_after.reboot_detected is False
    assert delta_after.in_delta.status is DeltaStatus.NORMAL
    assert delta_after.in_delta.bytes == 1000
    assert delta_after.in_delta.bytes_per_second == 100.0
    assert delta_after.out_delta.status is DeltaStatus.NORMAL
    assert delta_after.out_delta.bytes == 1000
    assert after.traffic.reboot_detected is False


async def test_polling_new_interface_without_previous_sample_is_insufficient(
    monkeypatch, resolve_varbind
):
    clock = _Clock(T0, T0 + timedelta(seconds=10))
    collector = _collector(clock=clock)
    base = _interface_columns(resolve_varbind)

    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        columns={**base, **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000})},
    )
    await collector.collect()

    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        columns={**base, **_counter_columns(resolve_varbind, {1: 1500, 2: 10}, {1: 2500, 2: 20})},
    )
    second = await collector.collect()

    by_index = {item.index: item for item in second.interfaces}
    assert by_index[1].delta.in_delta.status is DeltaStatus.NORMAL
    assert by_index[1].delta.in_delta.bytes == 500
    new_delta = by_index[2].delta
    assert new_delta is not None
    assert new_delta.in_delta.status is DeltaStatus.INSUFFICIENT_DATA
    assert new_delta.in_delta.bytes is None
    assert new_delta.in_delta.bytes_per_second is None
    assert new_delta.in_delta.detail == "missing previous reading"
    assert new_delta.out_delta.status is DeltaStatus.INSUFFICIENT_DATA


async def test_polling_failed_pass_keeps_previous_baseline(monkeypatch, resolve_varbind):
    clock = _Clock(T0, T0 + timedelta(seconds=10), T0 + timedelta(seconds=20))
    collector = _collector(clock=clock)
    base = _interface_columns(resolve_varbind)

    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        columns={**base, **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000})},
    )
    await collector.collect()

    # Pass 2: agent is silent.
    install_get(monkeypatch, resolve_varbind, {SYS_DESCR_OID: error_batch(errind.RequestTimedOut())})
    second = await collector.collect()
    assert second.snmp.available is False
    assert second.interfaces == []
    assert second.traffic.interface_counters_collected is False
    assert second.traffic.deltas_computed is False
    assert second.traffic.previous_collection_at is None
    assert second.complete is False

    # Pass 3: agent is back; the delta is measured against pass 1 (20 s elapsed).
    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        columns={**base, **_counter_columns(resolve_varbind, {1: 3000}, {1: 5000})},
    )
    third = await collector.collect()

    delta = third.interfaces[0].delta
    assert delta is not None
    assert delta.elapsed_seconds == 20.0
    assert delta.previous_timestamp == T0
    assert delta.current_timestamp == T0 + timedelta(seconds=20)
    assert delta.in_delta.status is DeltaStatus.NORMAL
    assert delta.in_delta.bytes == 2000
    assert delta.in_delta.bytes_per_second == 100.0
    assert third.traffic.previous_collection_at == T0
    assert third.traffic.elapsed_seconds == 20.0


async def test_reset_forgets_the_in_memory_baseline(monkeypatch, resolve_varbind):
    clock = _Clock(T0, T0 + timedelta(seconds=10))
    collector = _collector(clock=clock)
    base = _interface_columns(resolve_varbind)

    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        columns={**base, **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000})},
    )
    await collector.collect()

    collector.reset()
    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        columns={**base, **_counter_columns(resolve_varbind, {1: 3000}, {1: 5000})},
    )
    result = await collector.collect()

    assert result.interfaces[0].delta is None
    assert result.traffic.deltas_computed is False
    assert result.traffic.previous_collection_at is None
    assert result.traffic.elapsed_seconds is None
    assert result.interfaces[0].traffic.in_octets.value == 3000


async def test_poll_uses_configured_interval_and_iterations(monkeypatch, resolve_varbind):
    clock = _Clock(T0, T0 + timedelta(seconds=5))
    collector = _collector(clock=clock)
    base = _interface_columns(resolve_varbind)
    _install_full_snmp(
        monkeypatch,
        resolve_varbind,
        columns={**base, **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000})},
    )
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    results = [
        result async for result in collector.poll(interval=2.5, iterations=2, sleep=fake_sleep)
    ]

    assert len(results) == 2
    assert slept == [2.5]  # waited between collections, not after the last one
    assert results[0].interfaces[0].delta is None
    # Identical counters on the second pass: a zero-byte normal delta, not a missing one.
    second_delta = results[1].interfaces[0].delta
    assert second_delta is not None
    assert second_delta.in_delta.status is DeltaStatus.NORMAL
    assert second_delta.in_delta.bytes == 0
    assert second_delta.in_delta.bytes_per_second == 0.0
    assert second_delta.elapsed_seconds == 5.0


@pytest.mark.parametrize("interval", [0, -1, -0.5, float("nan"), float("inf"), float("-inf"), True, "5"])
def test_validate_poll_interval_rejects_invalid_values(interval):
    with pytest.raises(ValueError, match="positive number of seconds"):
        validate_poll_interval(interval)


@pytest.mark.parametrize("interval", [1, 0.5, 30])
def test_validate_poll_interval_accepts_positive_numbers(interval):
    assert validate_poll_interval(interval) == float(interval)


async def test_poll_rejects_invalid_interval_and_iterations():
    collector = _collector()

    with pytest.raises(ValueError, match="positive number of seconds"):
        async for _ in collector.poll(interval=0):
            pass
    with pytest.raises(ValueError, match="at least 1"):
        async for _ in collector.poll(interval=5, iterations=0):
            pass

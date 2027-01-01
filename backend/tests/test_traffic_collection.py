"""Tests for IF-MIB interface traffic counter collection (mocked, no router)."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from pydantic import ValidationError
from pysnmp.hlapi.v3arch.asyncio import Counter32, Counter64, TimeTicks
from pysnmp.proto import errind
from pysnmp.proto.rfc1905 import NoSuchInstance

from app.adapters.base import AdapterCapabilities, MeasurementScope
from app.adapters.snmp import client
from app.adapters.snmp.client import SYS_UPTIME_OID, SnmpSession
from app.adapters.snmp.errors import HealthStatus
from app.adapters.snmp.models import (
    InterfaceTrafficCounters,
    SnmpCapabilities,
    TrafficCounter,
)
from app.adapters.snmp.traffic import (
    IN_COUNTERS,
    OUT_COUNTERS,
    collect_interface_traffic,
    to_traffic_samples,
)
from app.core.traffic import Reliability, TrafficSample
from tests.snmp_fakes import batch, error_batch, install_get, install_walk, settings

HC_IN = IN_COUNTERS[0].oid
IN_32 = IN_COUNTERS[1].oid
HC_OUT = OUT_COUNTERS[0].oid
OUT_32 = OUT_COUNTERS[1].oid
SYS_UPTIME = SYS_UPTIME_OID


def _column(resolve_varbind, column_oid: str, rows: dict[int, object]) -> list:
    """One walk batch for a counter column given {ifIndex: pyasn1 value}."""
    return [
        batch(
            resolve_varbind,
            *((f"{column_oid}.{index}", value) for index, value in rows.items()),
        )
    ]


# --- Counter64 preferred, Counter32 fallback -------------------------------


async def test_collect_prefers_counter64_and_reports_capabilities(monkeypatch, resolve_varbind):
    get_calls = install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(123456)})
    walk_calls = install_walk(
        monkeypatch,
        {
            HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(1_000_000_000_123), 2: Counter64(500)}),
            HC_OUT: _column(resolve_varbind, HC_OUT, {1: Counter64(2_000_000_000_456), 2: Counter64(700)}),
            # 32-bit fallback columns return nothing on this agent
        },
    )

    result = await collect_interface_traffic(settings())

    assert result.snmp_available is True
    assert result.complete is True
    assert result.truncated is False
    assert result.errors == []
    assert result.sys_uptime_ticks == 123456
    assert result.collected_at.utcoffset() == timedelta(0)
    assert [c.interface_index for c in result.counters] == [1, 2]

    first = result.counters[0]
    assert first.in_octets == TrafficCounter(
        name="ifHCInOctets",
        oid=f"{HC_IN}.1",
        value=1_000_000_000_123,
        width=64,
        measurement_scope=MeasurementScope.INTERFACE,
        source="IF-MIB",
    )
    assert first.out_octets == TrafficCounter(
        name="ifHCOutOctets", oid=f"{HC_OUT}.1", value=2_000_000_000_456, width=64
    )
    assert result.counters[1].in_octets.value == 500
    assert result.counters[1].out_octets.value == 700

    assert result.capabilities == SnmpCapabilities(
        adapter="snmp-if-mib",
        interface_traffic=True,
        per_device_traffic=False,
        counter64=True,
        counter32_fallback=False,
        measurement_scope=MeasurementScope.INTERFACE,
    )
    assert [(o.name, o.reason) for o in result.unsupported_oids] == [
        ("ifInOctets", "agent returned no objects under this OID"),
        ("ifOutOctets", "agent returned no objects under this OID"),
    ]
    assert {o.name for o in result.supported_oids} == {
        "ifHCInOctets",
        "ifHCOutOctets",
        "sysUpTime",
    }
    assert walk_calls == [HC_IN, IN_32, HC_OUT, OUT_32]
    assert get_calls == [SYS_UPTIME]

    payload = json.loads(result.model_dump_json())
    assert set(payload) == {
        "host",
        "port",
        "version",
        "collected_at",
        "snmp_available",
        "sys_uptime_ticks",
        "counters",
        "capabilities",
        "supported_oids",
        "unsupported_oids",
        "errors",
        "truncated",
        "warnings",
        "complete",
    }
    # Interface counters are never advertised as per-device traffic.
    assert payload["capabilities"] == {
        "adapter": "snmp-if-mib",
        "measurement_scope": "interface",
        "interface_traffic": True,
        "per_device_traffic": False,
        "counter64": True,
        "counter32_fallback": False,
    }
    assert payload["complete"] is True
    assert payload["counters"][0]["in_octets"]["measurement_scope"] == "interface"
    assert payload["counters"][0]["in_octets"]["source"] == "IF-MIB"
    assert "s3cret-community" not in result.model_dump_json()


async def test_collect_falls_back_to_counter32_when_counter64_is_unsupported(
    monkeypatch, resolve_varbind
):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(100)})
    install_walk(
        monkeypatch,
        {
            IN_32: _column(resolve_varbind, IN_32, {1: Counter32(4_000_000_000), 2: Counter32(123)}),
            OUT_32: _column(resolve_varbind, OUT_32, {1: Counter32(1_000), 2: Counter32(2_000)}),
        },
    )

    result = await collect_interface_traffic(settings())

    assert [c.interface_index for c in result.counters] == [1, 2]
    assert result.counters[0].in_octets == TrafficCounter(
        name="ifInOctets", oid=f"{IN_32}.1", value=4_000_000_000, width=32
    )
    assert result.counters[0].out_octets == TrafficCounter(
        name="ifOutOctets", oid=f"{OUT_32}.1", value=1_000, width=32
    )
    assert result.capabilities.interface_traffic is True
    assert result.capabilities.counter64 is False
    assert result.capabilities.counter32_fallback is True
    assert result.capabilities.per_device_traffic is False
    assert {o.name for o in result.unsupported_oids} == {"ifHCInOctets", "ifHCOutOctets"}
    assert {o.name for o in result.supported_oids} == {"ifInOctets", "ifOutOctets", "sysUpTime"}
    assert result.complete is True
    assert result.errors == []


async def test_collect_v1_unsupported_counter64_falls_back_to_counter32(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(100)})
    walk_calls = install_walk(
        monkeypatch,
        {
            # SNMPv1 agents without ifXTable end the walk with noSuchName / no objects
            HC_IN: [error_batch(None, status=2, index=1)],
            HC_OUT: [error_batch(None, status=2, index=1)],
            IN_32: _column(resolve_varbind, IN_32, {1: Counter32(500)}),
            OUT_32: _column(resolve_varbind, OUT_32, {1: Counter32(700)}),
        },
        version="1",
    )

    result = await collect_interface_traffic(settings(version="1"))

    assert result.version == "1"
    assert walk_calls == [HC_IN, IN_32, HC_OUT, OUT_32]
    assert result.counters == [
        InterfaceTrafficCounters(
            interface_index=1,
            in_octets=TrafficCounter(name="ifInOctets", oid=f"{IN_32}.1", value=500, width=32),
            out_octets=TrafficCounter(name="ifOutOctets", oid=f"{OUT_32}.1", value=700, width=32),
        )
    ]
    assert result.capabilities.counter64 is False
    assert result.capabilities.counter32_fallback is True
    assert {o.name for o in result.unsupported_oids} == {"ifHCInOctets", "ifHCOutOctets"}
    assert result.complete is True


# --- missing / per-interface counters --------------------------------------


async def test_collect_missing_individual_counters_per_interface(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(100)})
    install_walk(
        monkeypatch,
        {
            HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(1000), 2: Counter64(2000)}),
            IN_32: _column(resolve_varbind, IN_32, {1: Counter32(999)}),  # ignored: Counter64 exists
            HC_OUT: _column(resolve_varbind, HC_OUT, {1: Counter64(3000)}),  # interface 2 missing
            OUT_32: _column(resolve_varbind, OUT_32, {2: Counter32(4000)}),  # fills only interface 2
        },
    )

    result = await collect_interface_traffic(settings())

    by_index = {c.interface_index: c for c in result.counters}
    assert by_index[1].in_octets == TrafficCounter(
        name="ifHCInOctets", oid=f"{HC_IN}.1", value=1000, width=64
    )
    assert by_index[1].out_octets == TrafficCounter(
        name="ifHCOutOctets", oid=f"{HC_OUT}.1", value=3000, width=64
    )
    assert by_index[2].in_octets == TrafficCounter(
        name="ifHCInOctets", oid=f"{HC_IN}.2", value=2000, width=64
    )
    assert by_index[2].out_octets == TrafficCounter(
        name="ifOutOctets", oid=f"{OUT_32}.2", value=4000, width=32
    )
    # Every counter carries its own name and width, so the mixed widths are explicit.
    assert result.capabilities.counter64 is True
    assert result.capabilities.counter32_fallback is True
    assert result.capabilities.interface_traffic is True
    assert {o.name for o in result.supported_oids} == {
        "ifHCInOctets",
        "ifInOctets",
        "ifHCOutOctets",
        "ifOutOctets",
        "sysUpTime",
    }
    assert result.errors == []
    assert result.complete is True


async def test_collect_interface_with_only_one_direction_keeps_other_missing(
    monkeypatch, resolve_varbind
):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(100)})
    install_walk(monkeypatch, {HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(500)})})

    result = await collect_interface_traffic(settings())

    assert result.counters == [
        InterfaceTrafficCounters(
            interface_index=1,
            in_octets=TrafficCounter(name="ifHCInOctets", oid=f"{HC_IN}.1", value=500, width=64),
            out_octets=None,
        )
    ]
    assert result.capabilities.interface_traffic is True
    assert result.capabilities.counter64 is True
    assert result.capabilities.counter32_fallback is False
    assert result.complete is True


async def test_collect_no_counters_at_all_reports_capabilities_false(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(100)})
    install_walk(monkeypatch, {})

    result = await collect_interface_traffic(settings())

    assert result.counters == []
    assert result.capabilities.interface_traffic is False
    assert result.capabilities.counter64 is False
    assert result.capabilities.counter32_fallback is False
    assert result.capabilities.per_device_traffic is False
    assert {o.name for o in result.unsupported_oids} == {
        "ifHCInOctets",
        "ifInOctets",
        "ifHCOutOctets",
        "ifOutOctets",
    }
    assert result.errors == []
    assert result.snmp_available is True
    assert result.complete is True


# --- failures and incomplete results --------------------------------------


async def test_collect_timeout_reports_error_not_unsupported_oid(monkeypatch):
    get_calls = install_get(monkeypatch, None, {})
    walk_calls = install_walk(monkeypatch, {HC_IN: [error_batch(errind.RequestTimedOut())]})

    result = await collect_interface_traffic(settings())

    assert result.snmp_available is False
    assert result.complete is False
    assert result.counters == []
    assert result.supported_oids == []
    assert result.unsupported_oids == []  # timeout is not an unsupported OID
    assert walk_calls == [HC_IN]  # fatal: no further walks, no uptime GET
    assert get_calls == []
    assert len(result.errors) == 1
    error = result.errors[0]
    assert (error.operation, error.oid) == ("walk ifHCInOctets", HC_IN)
    assert error.status is HealthStatus.TIMEOUT
    assert "cannot distinguish" in error.detail
    assert result.capabilities.interface_traffic is False
    assert result.capabilities.counter64 is False


async def test_collect_partial_results_after_timeout_in_second_direction(monkeypatch, resolve_varbind):
    get_calls = install_get(monkeypatch, resolve_varbind, {})
    walk_calls = install_walk(
        monkeypatch,
        {
            HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(100)}),
            HC_OUT: [error_batch(errind.RequestTimedOut())],
        },
    )

    result = await collect_interface_traffic(settings())

    assert result.counters == [
        InterfaceTrafficCounters(
            interface_index=1,
            in_octets=TrafficCounter(name="ifHCInOctets", oid=f"{HC_IN}.1", value=100, width=64),
            out_octets=None,
        )
    ]
    assert walk_calls == [HC_IN, IN_32, HC_OUT]  # stopped at the timeout
    assert get_calls == []  # uptime GET skipped after the fatal failure
    assert [e.operation for e in result.errors] == ["walk ifHCOutOctets"]
    assert result.errors[0].status is HealthStatus.TIMEOUT
    assert result.capabilities.interface_traffic is True
    assert result.capabilities.counter64 is True
    assert result.capabilities.counter32_fallback is False
    assert result.sys_uptime_ticks is None
    assert result.complete is False


async def test_collect_truncated_walk_is_reported_and_result_is_incomplete(
    monkeypatch, resolve_varbind
):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(5)})
    real_walk = SnmpSession.walk

    async def limited_walk(self, oid, **kwargs):
        return await real_walk(self, oid, max_rows=2, **kwargs)

    monkeypatch.setattr(SnmpSession, "walk", limited_walk)
    install_walk(
        monkeypatch,
        {
            HC_IN: _column(
                resolve_varbind, HC_IN, {1: Counter64(10), 2: Counter64(20), 3: Counter64(30)}
            ),
            HC_OUT: _column(resolve_varbind, HC_OUT, {1: Counter64(1)}),
        },
    )

    result = await collect_interface_traffic(settings())

    assert result.truncated is True
    assert result.complete is False
    assert result.errors == []
    assert [c.interface_index for c in result.counters] == [1, 2]  # only rows actually read
    assert result.counters[0].out_octets is not None
    assert result.counters[1].out_octets is None
    assert [w.operation for w in result.warnings] == ["walk ifHCInOctets"]
    assert result.warnings[0].oid == HC_IN
    assert "2 rows" in result.warnings[0].detail
    assert "incomplete" in result.warnings[0].detail
    assert result.capabilities.counter64 is True
    assert result.capabilities.interface_traffic is True


async def test_collect_uptime_failure_is_reported_but_counters_are_kept(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: error_batch(errind.RequestTimedOut())})
    install_walk(
        monkeypatch,
        {
            HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(100)}),
            HC_OUT: _column(resolve_varbind, HC_OUT, {1: Counter64(200)}),
        },
    )

    result = await collect_interface_traffic(settings())

    assert result.sys_uptime_ticks is None
    assert result.counters[0].in_octets is not None
    assert [e.operation for e in result.errors] == ["get sysUpTime"]
    assert result.errors[0].status is HealthStatus.TIMEOUT
    assert result.complete is False
    assert result.capabilities.interface_traffic is True


async def test_collect_unsupported_uptime_is_reported_as_unsupported_oid(monkeypatch, resolve_varbind):
    install_get(
        monkeypatch,
        resolve_varbind,
        {SYS_UPTIME: (None, 0, 0, (resolve_varbind(SYS_UPTIME, NoSuchInstance("")),))},
    )
    install_walk(
        monkeypatch,
        {
            HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(100)}),
            HC_OUT: _column(resolve_varbind, HC_OUT, {1: Counter64(200)}),
        },
    )

    result = await collect_interface_traffic(settings())

    assert result.sys_uptime_ticks is None
    assert {o.name for o in result.unsupported_oids} == {
        "ifInOctets",
        "ifOutOctets",
        "sysUpTime",
    }
    assert result.errors == []
    assert result.complete is True


async def test_collect_unsupported_version_reports_session_error(monkeypatch):
    def _no_engine(*args, **kwargs):
        raise AssertionError("no engine may be created for an unsupported version")

    monkeypatch.setattr(client, "SnmpEngine", _no_engine)

    result = await collect_interface_traffic(settings(version="3"))

    assert result.version == "3"
    assert result.snmp_available is False
    assert result.complete is False
    assert result.counters == []
    assert result.capabilities.interface_traffic is False
    assert result.capabilities.per_device_traffic is False
    assert len(result.errors) == 1
    assert result.errors[0].operation == "session"
    assert result.errors[0].status is HealthStatus.UNSUPPORTED_VERSION


async def test_collect_errors_never_contain_community(monkeypatch):
    install_walk(monkeypatch, {HC_IN: [error_batch(errind.RequestTimedOut())]})

    result = await collect_interface_traffic(settings(community="never-leak-this"))

    assert "never-leak-this" not in result.model_dump_json()


# --- samples and capability guarantees -------------------------------------


async def test_to_traffic_samples_preserves_scope_widths_and_source(monkeypatch, resolve_varbind):
    install_get(monkeypatch, resolve_varbind, {SYS_UPTIME: TimeTicks(100)})
    install_walk(
        monkeypatch,
        {
            HC_IN: _column(resolve_varbind, HC_IN, {1: Counter64(1000), 2: Counter64(2000)}),
            HC_OUT: _column(resolve_varbind, HC_OUT, {1: Counter64(3000)}),
            OUT_32: _column(resolve_varbind, OUT_32, {2: Counter32(4000)}),
        },
    )
    result = await collect_interface_traffic(settings())

    samples = to_traffic_samples(result)

    assert samples == [
        TrafficSample(
            scope=MeasurementScope.INTERFACE,
            target_id="interface:1",
            adapter="snmp-if-mib",
            source="IF-MIB",
            timestamp=result.collected_at,
            in_octets=1000,
            out_octets=3000,
            in_counter_width=64,
            out_counter_width=64,
            in_counter_name="ifHCInOctets",
            out_counter_name="ifHCOutOctets",
        ),
        TrafficSample(
            scope=MeasurementScope.INTERFACE,
            target_id="interface:2",
            adapter="snmp-if-mib",
            source="IF-MIB",
            timestamp=result.collected_at,
            in_octets=2000,
            out_octets=4000,
            in_counter_width=64,
            out_counter_width=32,
            in_counter_name="ifHCInOctets",
            out_counter_name="ifOutOctets",
        ),
    ]
    assert all(s.scope is MeasurementScope.INTERFACE for s in samples)
    assert all(s.reliability is Reliability.MEASURED for s in samples)


def test_snmp_capabilities_cannot_claim_per_device_traffic():
    caps = SnmpCapabilities(interface_traffic=True, counter64=True, counter32_fallback=True)
    assert caps.per_device_traffic is False
    assert caps.measurement_scope is MeasurementScope.INTERFACE
    assert caps.adapter == "snmp-if-mib"

    with pytest.raises(ValidationError):
        SnmpCapabilities(per_device_traffic=True)

    # The shared base defaults every capability to False (no optimistic claims).
    base = AdapterCapabilities()
    assert base.interface_traffic is False
    assert base.per_device_traffic is False
    # Adapters may extend capability reporting with their own flags.
    extended = AdapterCapabilities(interface_traffic=True, counter64=True)
    assert extended.model_dump() == {
        "interface_traffic": True,
        "per_device_traffic": False,
        "counter64": True,
    }

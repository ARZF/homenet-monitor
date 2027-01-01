"""Stage 2 persistence tests: transactions, deduplication, IP periods, daily usage, adapters."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select

from app.adapters.base import MeasurementScope
from app.adapters.per_device_traffic import AdapterHealth, PerDeviceTrafficCapabilities
from app.adapters.snmp.errors import HealthStatus
from app.adapters.snmp.models import SnmpCapabilities
from app.core.device_traffic import (
    AttributionBasis,
    DeviceIdentityBasis,
    DeviceTrafficSample,
    DeviceTrafficSource,
    TrafficCoverage,
    TrafficDirection,
    TrafficReliability,
)
from app.core.devices import Confidence, DeviceObservation, DeviceSource, merge_observations
from app.core.traffic import CounterDelta, DeltaStatus, TrafficDelta
from app.db import create_db_engine, create_session_factory
from app.models import AdapterStatus, CollectionRun, DailyUsage, Device, DeviceIpHistory, Interface, TrafficSample
from app.repositories import DailyUsageRepository
from app.schemas.collector import (
    CollectorError,
    CollectorResult,
    GatewaySummary,
    InterfaceSnapshot,
    IpfixCollectorSummary,
    IpfixConfigView,
    IpfixInventorySummary,
    SnmpSummary,
    TrafficSummary,
)
from app.services.inventory_snapshot import InventoryInterface, InventorySnapshot
from app.services.persistence import PersistenceError, PersistenceService, _compute_run_key, _json_ready

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(minutes=5)
T2 = T0 + timedelta(minutes=10)
MAC_A = "a8:bb:cc:dd:ee:01"
MAC_B = "a8:bb:cc:dd:ee:02"
DEVICE_A = f"mac:{MAC_A}"
DEVICE_B = f"mac:{MAC_B}"
ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


def _alembic_config(url: str) -> Config:
    config = Config(str(ALEMBIC_INI))
    config.set_main_option("sqlalchemy.url", url)
    return config


@pytest.fixture
def env(tmp_path):
    url = f"sqlite:///{(tmp_path / 'persistence.db').as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    SessionLocal = create_session_factory(engine)
    yield PersistenceService(SessionLocal), SessionLocal, engine
    engine.dispose()


def _obs(
    ip: str,
    mac: str = MAC_A,
    *,
    observed_at: datetime = T0,
    hostname: str | None = "laptop",
    source: DeviceSource = DeviceSource.ARP_CACHE,
    confidence: Confidence = Confidence.HIGH,
) -> DeviceObservation:
    return DeviceObservation(
        source=source,
        ip_address=ip,
        mac_address=mac,
        confidence=confidence,
        observed_at=observed_at,
        entry_type="dynamic",
        hostname=hostname,
    )


def _snapshot(
    *observations: DeviceObservation,
    collected_at: datetime = T0,
    interfaces: list[InventoryInterface] | None = None,
    truncated: bool = False,
) -> InventorySnapshot:
    devices, conflicts = merge_observations(observations, discovery_timestamp=collected_at)
    return InventorySnapshot(
        collected_at=collected_at,
        devices=devices,
        conflicts=conflicts,
        interfaces=interfaces or [],
        truncated=truncated,
    )


def _interface(
    *,
    observed_at: datetime = T0,
    agent_key: str = "198.51.100.7:161",
    index: int = 1,
    name: str | None = "eth0",
    description: str | None = "LAN",
    mac: str | None = "a8:bb:cc:dd:ee:fe",
    interface_type: int | None = 6,
) -> InventoryInterface:
    return InventoryInterface(
        agent_key=agent_key,
        interface_index=index,
        name=name,
        description=description,
        mac_address=mac,
        interface_type=interface_type,
        observed_at=observed_at,
    )


def _normal_delta(
    *,
    in_bytes: int | None = 1000,
    out_bytes: int | None = 2000,
    in_status: DeltaStatus = DeltaStatus.NORMAL,
    out_status: DeltaStatus = DeltaStatus.NORMAL,
    current: datetime = T0,
) -> TrafficDelta:
    return TrafficDelta(
        target_id="interface:1",
        scope=MeasurementScope.INTERFACE,
        previous_timestamp=current - timedelta(seconds=60),
        current_timestamp=current,
        elapsed_seconds=60.0,
        reboot_detected=False,
        in_delta=CounterDelta(
            status=in_status,
            bytes=in_bytes,
            previous_value=1000 if in_bytes is not None else 1000,
            current_value=(1000 + in_bytes) if in_bytes is not None else 700,
            width=64,
        ),
        out_delta=CounterDelta(
            status=out_status,
            bytes=out_bytes,
            previous_value=2000 if out_bytes is not None else 2000,
            current_value=(2000 + out_bytes) if out_bytes is not None else 1500,
            width=64,
        ),
    )


def _device_sample(
    *,
    device_id: str = DEVICE_A,
    bytes_: int = 500,
    direction: TrafficDirection = TrafficDirection.UPLOAD,
    reliability: TrafficReliability = TrafficReliability.EXACT,
    timestamp: datetime = T0,
    confidence: Confidence | None = Confidence.MEDIUM,
    coverage: TrafficCoverage = TrafficCoverage.UNKNOWN,
) -> DeviceTrafficSample:
    return DeviceTrafficSample(
        device_id=device_id,
        source=DeviceTrafficSource.IPFIX,
        attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
        direction=direction,
        bytes=bytes_,
        timestamp=timestamp,
        reliability=reliability,
        confidence=confidence,
        coverage=coverage,
        adapter="ipfix-flow-receiver",
    )


def _ipfix_summary(
    samples: list[DeviceTrafficSample] | None = None,
    *,
    status: str = "traffic_observed_exact",
    reliability_modes: list[TrafficReliability] | None = None,
    healthy: bool = True,
    enabled: bool = True,
    configured: bool = True,
    health_detail: str = "listening",
) -> IpfixCollectorSummary:
    samples = samples or []
    if reliability_modes is None:
        reliability_modes = [TrafficReliability.EXACT] if samples else []
    capabilities = (
        PerDeviceTrafficCapabilities(
            adapter="ipfix-flow-receiver",
            configured=True,
            per_device_traffic=True,
            supported_sources=[DeviceTrafficSource.IPFIX],
            supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
            reliability_modes=reliability_modes or [TrafficReliability.UNKNOWN],
            separates_lan_local_traffic=True,
            identity_basis=DeviceIdentityBasis.IP,
        )
        if status.startswith("traffic_observed")
        else PerDeviceTrafficCapabilities(adapter="ipfix-flow-receiver", configured=True)
    )
    return IpfixCollectorSummary(
        enabled=enabled,
        status=status,
        configured=configured,
        adapter="ipfix-flow-receiver",
        config=IpfixConfigView(
            enabled=True,
            bind_host="127.0.0.1",
            bind_port=4739,
            local_subnets=["192.168.1.0/24"],
            router_addresses=["192.168.1.1"],
        ),
        health=AdapterHealth(healthy=healthy, detail=health_detail),
        capabilities=capabilities,
        samples=samples,
        diagnostics=[],
        ignored_flow_counts={"lan_local": 1},
        inventory=IpfixInventorySummary(
            device_count=1,
            refresh_interval_seconds=300.0,
        ),
    )


def _result(
    *,
    collected_at: datetime = T0,
    interfaces: list[InterfaceSnapshot] | None = None,
    ipfix: IpfixCollectorSummary | None = None,
    errors: list[CollectorError] | None = None,
    warnings: list | None = None,
    snmp_available: bool = True,
    snmp_status: HealthStatus = HealthStatus.OK,
    gateway_address: str | None = "192.0.2.1",
) -> CollectorResult:
    return CollectorResult(
        collected_at=collected_at,
        gateway=GatewaySummary(address=gateway_address) if gateway_address else None,
        snmp=SnmpSummary(
            host="198.51.100.7",
            port=161,
            version="2c",
            available=snmp_available,
            status=snmp_status,
        ),
        system=None,
        interfaces=interfaces or [],
        capabilities=SnmpCapabilities(interface_traffic=bool(interfaces), counter64=True),
        traffic=TrafficSummary(
            interface_counters_collected=bool(interfaces),
            adapter="snmp-if-mib",
        ),
        unsupported_oids=[],
        truncated=False,
        warnings=warnings or [],
        errors=errors or [],
        ipfix=ipfix,
    )


def _iface_snapshot(index: int = 1, delta: TrafficDelta | None = None) -> InterfaceSnapshot:
    return InterfaceSnapshot(
        index=index,
        if_descr="eth0",
        if_name="eth0",
        if_phys_address="a8:bb:cc:dd:ee:fe",
        if_type=6,
        if_admin_status=1,
        if_oper_status=1,
        traffic=None,
        delta=delta,
    )


def _count(session, model) -> int:
    return int(session.scalar(select(func.count()).select_from(model)) or 0)


def test_save_collector_result_persists_all_entities_and_daily_usage(env):
    service, SessionLocal, _engine = env
    snapshot = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    result = _result(
        interfaces=[_iface_snapshot(1, _normal_delta(in_bytes=1000, out_bytes=2000))],
        ipfix=_ipfix_summary([_device_sample(bytes_=500)]),
    )

    saved = service.save_collector_result(result, snapshot, trigger="test")

    assert saved.created is True
    assert saved.inserted_samples == 3
    assert saved.skipped_samples == 0
    assert saved.affected_dates == (T0.date(),)

    with SessionLocal() as session:
        assert _count(session, CollectionRun) == 1
        run = session.scalar(select(CollectionRun))
        assert run.status == "success" and run.complete is True
        assert run.snmp_status == "ok"
        assert run.ipfix_status == "traffic_observed_exact"
        assert run.trigger == "test"
        assert run.metadata_json["interfaces"][0]["delta"]["in_delta"]["status"] == "normal"
        assert run.metadata_json["interfaces"][0]["delta"]["out_delta"]["bytes"] == 2000
        assert run.metadata_json["ipfix"]["status"] == "traffic_observed_exact"
        assert "samples" not in run.metadata_json["ipfix"]

        device = session.scalar(select(Device))
        assert (device.device_id, device.mac_address, device.hostname) == (DEVICE_A, MAC_A, "laptop")
        assert device.first_seen == T0 and device.last_seen == T0
        assert device.identity_confidence == "high"
        assert device.metadata_json["ambiguous"] is False
        assert device.metadata_json["sources"] == ["arp_cache"]

        history = list(session.scalars(select(DeviceIpHistory)))
        assert len(history) == 1
        assert (history[0].device_id, history[0].ip_address) == (DEVICE_A, "192.168.1.10")
        assert history[0].ended_at is None
        assert history[0].confidence == "high"

        interface = session.scalar(select(Interface))
        assert (interface.agent_key, interface.interface_index, interface.name) == (
            "198.51.100.7:161",
            1,
            "eth0",
        )

        samples = list(session.scalars(select(TrafficSample).order_by(TrafficSample.id)))
        assert len(samples) == 3
        by_scope = {(s.measurement_scope, s.direction): s for s in samples}
        assert set(by_scope) == {("interface", "in"), ("interface", "out"), ("device", "upload")}
        interface_in = by_scope[("interface", "in")]
        assert (
            interface_in.device_id,
            interface_in.interface_id,
            interface_in.source,
            interface_in.bytes,
            interface_in.reliability,
            interface_in.coverage,
            interface_in.attribution_basis,
        ) == (None, interface.id, "snmp", 1000, "exact", "unknown", None)
        interface_out = by_scope[("interface", "out")]
        assert interface_out.device_id is None and interface_out.bytes == 2000
        device_sample = by_scope[("device", "upload")]
        assert (
            device_sample.device_id,
            device_sample.interface_id,
            device_sample.source,
            device_sample.bytes,
            device_sample.reliability,
            device_sample.confidence,
            device_sample.coverage,
            device_sample.attribution_basis,
        ) == (DEVICE_A, None, "ipfix", 500, "exact", "medium", "unknown", "pre_nat_lan_flow")

        daily = list(session.scalars(select(DailyUsage).order_by(DailyUsage.scope_key, DailyUsage.direction)))
        assert len(daily) == 3
        daily_map = {(row.measurement_scope, row.scope_key, row.direction, row.reliability): row.total_bytes for row in daily}
        assert daily_map == {
            ("interface", f"interface:{interface.id}", "in", "exact"): 1000,
            ("interface", f"interface:{interface.id}", "out", "exact"): 2000,
            ("device", f"device:{DEVICE_A}", "upload", "exact"): 500,
        }
        # No combined interface+device total exists.
        assert all(row.total_bytes != 3500 for row in daily)

        adapters = {row.adapter_name: row for row in session.scalars(select(AdapterStatus))}
        assert set(adapters) == {"snmp-if-mib", "ipfix-flow-receiver"}
        assert adapters["snmp-if-mib"].healthy is True
        assert adapters["snmp-if-mib"].config == {
            "host": "198.51.100.7",
            "port": 161,
            "version": "2c",
        }
        assert "community" not in str(adapters["snmp-if-mib"].config).lower()
        assert adapters["ipfix-flow-receiver"].status == "traffic_observed_exact"
        assert adapters["ipfix-flow-receiver"].config["bind_port"] == 4739


def test_save_is_idempotent_for_same_result_and_does_not_double_count(env):
    service, SessionLocal, _engine = env
    snapshot = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    result = _result(
        interfaces=[_iface_snapshot(1, _normal_delta())],
        ipfix=_ipfix_summary([_device_sample()]),
    )

    first = service.save_collector_result(result, snapshot)
    second = service.save_collector_result(result, snapshot)
    # Different measured start/finish does not change run_key (built from collected_at+result).
    third = service.save_collector_result(
        result, snapshot, started_at=T0 - timedelta(seconds=1), finished_at=T0 + timedelta(seconds=1)
    )

    assert first.created is True and first.inserted_samples == 3
    assert second.created is False and second.collection_run_id == first.collection_run_id
    assert second.inserted_samples == 0 and second.affected_dates == ()
    assert third.created is False and third.collection_run_id == first.collection_run_id
    with SessionLocal() as session:
        assert _count(session, CollectionRun) == 1
        assert _count(session, TrafficSample) == 3
        assert _count(session, DeviceIpHistory) == 1
        assert _count(session, DailyUsage) == 3
        daily = {row.total_bytes for row in session.scalars(select(DailyUsage))}
        assert daily == {1000, 2000, 500}
        assert _count(session, AdapterStatus) == 2


def test_two_distinct_runs_with_identical_sample_values_are_kept(env):
    service, SessionLocal, _engine = env
    snapshot = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    # Same device sample timestamp/bytes/direction, but a different CollectorResult run
    # (collected_at differs). It must NOT be deleted just because timestamp/bytes match.
    first = _result(collected_at=T0, ipfix=_ipfix_summary([_device_sample(timestamp=T0, bytes_=500)]))
    second = _result(collected_at=T1, ipfix=_ipfix_summary([_device_sample(timestamp=T0, bytes_=500)]))
    # Interface delta timestamp follows result collected_at, so only device sample matches.

    saved1 = service.save_collector_result(first, snapshot)
    saved2 = service.save_collector_result(second, snapshot)

    assert saved1.created and saved2.created
    assert saved2.collection_run_id != saved1.collection_run_id
    with SessionLocal() as session:
        assert _count(session, CollectionRun) == 2
        device_samples = list(
            session.scalars(select(TrafficSample).where(TrafficSample.measurement_scope == "device"))
        )
        assert len(device_samples) == 2
        assert all(sample.timestamp == T0 and sample.bytes == 500 for sample in device_samples)
        daily = session.scalar(
            select(DailyUsage).where(
                DailyUsage.measurement_scope == "device",
                DailyUsage.scope_key == f"device:{DEVICE_A}",
                DailyUsage.direction == "upload",
                DailyUsage.reliability == "exact",
            )
        )
        assert daily is not None and daily.total_bytes == 1000  # two real runs, two samples


def test_interface_device_and_reliability_are_never_mixed(env):
    service, SessionLocal, _engine = env
    snapshot = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    samples = [
        _device_sample(reliability=TrafficReliability.EXACT, bytes_=100),
        _device_sample(reliability=TrafficReliability.SAMPLED, bytes_=200),
        _device_sample(reliability=TrafficReliability.UNKNOWN, bytes_=300),
        _device_sample(
            reliability=TrafficReliability.EXACT,
            direction=TrafficDirection.DOWNLOAD,
            bytes_=400,
            timestamp=T0,
        ),
    ]
    result = _result(
        interfaces=[_iface_snapshot(1, _normal_delta(in_bytes=1000, out_bytes=2000))],
        ipfix=_ipfix_summary(samples, status="traffic_observed_mixed_reliability"),
    )
    saved = service.save_collector_result(result, snapshot)
    assert saved.inserted_samples == 6

    with SessionLocal() as session:
        rows = list(session.scalars(select(DailyUsage)))
        assert len(rows) == 6
        by_key = {
            (row.measurement_scope, row.direction, row.reliability): row.total_bytes for row in rows
        }
        assert by_key == {
            ("device", "upload", "exact"): 100,
            ("device", "upload", "sampled"): 200,
            ("device", "upload", "unknown"): 300,
            ("device", "download", "exact"): 400,
            ("interface", "in", "exact"): 1000,
            ("interface", "out", "exact"): 2000,
        }
        # Each reliability has its own sample; no destination row sums different reliabilities.
        device_samples = list(
            session.scalars(select(TrafficSample).where(TrafficSample.measurement_scope == "device"))
        )
        assert sorted(s.reliability for s in device_samples if s.direction == "upload") == [
            "exact",
            "sampled",
            "unknown",
        ]


def test_invalid_deltas_do_not_create_samples_but_status_is_preserved(env):
    service, SessionLocal, _engine = env
    snapshot = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    delta = _normal_delta(
        in_bytes=None,
        out_bytes=700,
        in_status=DeltaStatus.RESET,
        out_status=DeltaStatus.NORMAL,
    )
    result = _result(interfaces=[_iface_snapshot(1, delta)], ipfix=None)
    saved = service.save_collector_result(result, snapshot)

    assert saved.created is True and saved.inserted_samples == 1
    with SessionLocal() as session:
        rows = list(session.scalars(select(TrafficSample)))
        assert len(rows) == 1
        assert (rows[0].direction, rows[0].bytes) == ("out", 700)
        run = session.scalar(select(CollectionRun))
        raw = run.metadata_json["interfaces"][0]["delta"]
        assert raw["in_delta"]["status"] == "reset" and raw["in_delta"]["bytes"] is None
        assert raw["out_delta"]["status"] == "normal" and raw["out_delta"]["bytes"] == 700
        adapters = {row.adapter_name: row for row in session.scalars(select(AdapterStatus))}
        assert adapters["ipfix-flow-receiver"].status == "disabled"
        assert adapters["ipfix-flow-receiver"].enabled is False


def test_daily_usage_is_reconstructible_from_traffic_samples(env):
    service, SessionLocal, _engine = env
    snapshot = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    saved = service.save_collector_result(
        _result(interfaces=[_iface_snapshot(1, _normal_delta())], ipfix=_ipfix_summary([_device_sample()])),
        snapshot,
    )
    assert saved.created
    with SessionLocal() as session:
        before = {
            (row.date, row.measurement_scope, row.scope_key, row.direction, row.reliability): row.total_bytes
            for row in session.scalars(select(DailyUsage))
        }
        session.execute(DailyUsage.__table__.delete())
        session.commit()
        assert _count(session, DailyUsage) == 0
        DailyUsageRepository(session).rebuild_for_dates({T0.date()})
        session.commit()
        after = {
            (row.date, row.measurement_scope, row.scope_key, row.direction, row.reliability): row.total_bytes
            for row in session.scalars(select(DailyUsage))
        }
        assert after == before
        # Rebuilding again is safe/idempotent.
        DailyUsageRepository(session).rebuild_for_dates({T0.date()})
        session.commit()
        assert _count(session, DailyUsage) == len(before)


def test_ip_history_creates_new_periods_on_ip_change_and_return(env):
    service, SessionLocal, _engine = env
    snapshot1 = _snapshot(_obs("192.168.1.10", observed_at=T0), collected_at=T0)
    snapshot2 = _snapshot(_obs("192.168.1.11", observed_at=T1), collected_at=T1)
    snapshot3 = _snapshot(_obs("192.168.1.10", observed_at=T2), collected_at=T2)
    service.save_collector_result(_result(collected_at=T0), snapshot1)
    service.save_collector_result(_result(collected_at=T1), snapshot2)
    service.save_collector_result(_result(collected_at=T2), snapshot3)

    with SessionLocal() as session:
        history = list(
            session.scalars(
                select(DeviceIpHistory).order_by(DeviceIpHistory.first_seen, DeviceIpHistory.id)
            )
        )
        assert [(row.ip_address, row.first_seen, row.last_seen, row.ended_at) for row in history] == [
            ("192.168.1.10", T0, T0, T1),
            ("192.168.1.11", T1, T1, T2),
            ("192.168.1.10", T2, T2, None),
        ]
        assert all(row.device_id == DEVICE_A for row in history)
        # Device identity remains MAC-based; no new device on IP change.
        assert _count(session, Device) == 1
        device = session.scalar(select(Device))
        assert device.device_id == DEVICE_A and device.first_seen == T0 and device.last_seen == T2


def test_ip_ownership_transfer_closes_previous_owner_and_opens_new_period(env):
    service, SessionLocal, _engine = env
    snapshot1 = _snapshot(_obs("192.168.1.10", MAC_A, observed_at=T0), collected_at=T0)
    # In snapshot 2, B owns .10; A is still present but now at .11.
    snapshot2 = _snapshot(
        _obs("192.168.1.11", MAC_A, observed_at=T1),
        _obs("192.168.1.10", MAC_B, observed_at=T1),
        collected_at=T1,
    )
    service.save_collector_result(_result(collected_at=T0), snapshot1)
    service.save_collector_result(_result(collected_at=T1), snapshot2)

    with SessionLocal() as session:
        ten = list(
            session.scalars(
                select(DeviceIpHistory)
                .where(DeviceIpHistory.ip_address == "192.168.1.10")
                .order_by(DeviceIpHistory.first_seen)
            )
        )
        assert [(row.device_id, row.first_seen, row.ended_at) for row in ten] == [
            (DEVICE_A, T0, T1),
            (DEVICE_B, T1, None),
        ]
        eleven = list(
            session.scalars(select(DeviceIpHistory).where(DeviceIpHistory.ip_address == "192.168.1.11"))
        )
        assert [(row.device_id, row.ended_at) for row in eleven] == [(DEVICE_A, None)]
        assert _count(session, Device) == 2


def test_ambiguous_ip_snapshot_is_conservative(env):
    service, SessionLocal, _engine = env
    snapshot1 = _snapshot(_obs("192.168.1.10", MAC_A, observed_at=T0), collected_at=T0)
    service.save_collector_result(_result(collected_at=T0), snapshot1)
    # Both MACs claim .10 -> ambiguous; no period may be closed or opened for .10.
    snapshot2 = _snapshot(
        _obs("192.168.1.10", MAC_A, observed_at=T1),
        _obs("192.168.1.10", MAC_B, observed_at=T1),
        collected_at=T1,
    )
    service.save_collector_result(_result(collected_at=T1), snapshot2)

    with SessionLocal() as session:
        periods = list(session.scalars(select(DeviceIpHistory).order_by(DeviceIpHistory.id)))
        assert len(periods) == 1
        assert (periods[0].device_id, periods[0].ended_at) == (DEVICE_A, None)
        devices = {row.device_id: row for row in session.scalars(select(Device))}
        assert set(devices) == {DEVICE_A, DEVICE_B}
        assert devices[DEVICE_A].metadata_json["ambiguous"] is True
        assert devices[DEVICE_B].metadata_json["ambiguous"] is True
        run2 = session.scalar(select(CollectionRun).where(CollectionRun.started_at == T1))
        assert run2.metadata_json["ambiguous_ips"] == ["192.168.1.10"]
        assert len(run2.metadata_json["snapshot_conflicts"]) == 1


def test_device_removed_from_snapshot_is_retained_with_history(env):
    service, SessionLocal, _engine = env
    snapshot1 = _snapshot(_obs("192.168.1.10", observed_at=T0), collected_at=T0)
    service.save_collector_result(_result(collected_at=T0), snapshot1)
    snapshot2 = InventorySnapshot(collected_at=T1, devices=[], conflicts=[], interfaces=[])
    service.save_collector_result(_result(collected_at=T1), snapshot2)

    with SessionLocal() as session:
        assert _count(session, Device) == 1
        device = session.scalar(select(Device))
        assert device.device_id == DEVICE_A and device.last_seen == T0
        period = session.scalar(select(DeviceIpHistory))
        assert (period.device_id, period.ended_at) == (DEVICE_A, None)
        assert _count(session, CollectionRun) == 2


def test_unknown_device_ipfix_sample_is_skipped_and_traceable(env):
    service, SessionLocal, _engine = env
    snapshot = InventorySnapshot(collected_at=T0, devices=[], interfaces=[])
    result = _result(
        ipfix=_ipfix_summary([_device_sample(device_id="mac:aa:bb:cc:dd:ee:99", bytes_=900)])
    )
    saved = service.save_collector_result(result, snapshot)

    assert saved.created is True
    assert saved.inserted_samples == 0 and saved.skipped_samples == 1
    with SessionLocal() as session:
        assert _count(session, Device) == 0  # no fabricated device
        assert _count(session, TrafficSample) == 0
        assert _count(session, DailyUsage) == 0
        run = session.scalar(select(CollectionRun))
        assert run.status == "partial"
        assert any(
            error.get("status") == "unknown_device" and error.get("device_id") == "mac:aa:bb:cc:dd:ee:99"
            for error in run.errors
        )
        skipped = run.metadata_json["skipped_samples"]
        assert len(skipped) == 1 and skipped[0]["status"] == "unknown_device"
        assert "no device was fabricated" in skipped[0]["detail"]


def test_interfaces_are_scoped_per_agent_and_updated(env):
    service, SessionLocal, _engine = env
    snapshot1 = _snapshot(
        _obs("192.168.1.10"),
        interfaces=[
            _interface(agent_key="198.51.100.7:161", index=1, name="eth0"),
            _interface(agent_key="198.51.100.8:161", index=1, name="other-eth0"),
        ],
        collected_at=T0,
    )
    service.save_collector_result(_result(collected_at=T0), snapshot1)
    snapshot2 = _snapshot(
        _obs("192.168.1.10", observed_at=T1),
        interfaces=[
            _interface(
                agent_key="198.51.100.7:161",
                index=1,
                name="eth0-renamed",
                description="LAN updated",
                observed_at=T1,
            )
        ],
        collected_at=T1,
    )
    service.save_collector_result(_result(collected_at=T1), snapshot2)

    with SessionLocal() as session:
        rows = list(
            session.scalars(select(Interface).order_by(Interface.agent_key, Interface.interface_index))
        )
        assert [(r.agent_key, r.interface_index, r.name, r.first_seen, r.last_seen) for r in rows] == [
            ("198.51.100.7:161", 1, "eth0-renamed", T0, T1),
            ("198.51.100.8:161", 1, "other-eth0", T0, T0),
        ]
        assert rows[0].description == "LAN updated"


def test_rollback_on_failure_preserves_previous_data(env, monkeypatch):
    service, SessionLocal, _engine = env
    snapshot1 = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    result1 = _result(
        interfaces=[_iface_snapshot(1, _normal_delta())],
        ipfix=_ipfix_summary([_device_sample()]),
    )
    service.save_collector_result(result1, snapshot1)

    snapshot2 = _snapshot(
        _obs("192.168.1.20", MAC_B, observed_at=T1),
        interfaces=[_interface(observed_at=T1)],
        collected_at=T1,
    )
    result2 = _result(
        collected_at=T1,
        interfaces=[_iface_snapshot(1, _normal_delta(current=T1))],
        ipfix=_ipfix_summary([_device_sample(device_id=DEVICE_B, timestamp=T1)]),
    )

    from app.repositories.traffic import TrafficRepository

    def boom(self, values):
        raise RuntimeError("simulated database write failure")

    monkeypatch.setattr(TrafficRepository, "insert_ignore_conflict", boom)
    with pytest.raises(PersistenceError, match="simulated database write failure"):
        service.save_collector_result(result2, snapshot2)

    with SessionLocal() as session:
        # Everything from the failed transaction was rolled back; first run is intact.
        assert _count(session, CollectionRun) == 1
        assert _count(session, Device) == 1
        assert session.scalar(select(Device)).device_id == DEVICE_A
        assert _count(session, TrafficSample) == 3
        assert _count(session, DailyUsage) == 3
        period = session.scalar(select(DeviceIpHistory))
        assert (period.device_id, period.ended_at) == (DEVICE_A, None)
        assert _count(session, Interface) == 1
        assert session.scalar(select(Interface)).last_seen == T0
        assert session.scalar(select(CollectionRun)).id == 1


def test_naive_timestamps_are_rejected(env):
    service, _SessionLocal, _engine = env
    naive = datetime(2026, 1, 1, 12, 0, 0)
    snapshot = _snapshot(_obs("192.168.1.10"), collected_at=T0)
    result = _result(collected_at=naive)
    with pytest.raises(ValueError, match="timezone-aware"):
        service.save_collector_result(result, snapshot)


def test_adapter_status_tracks_errors_and_preserves_last_success(env):
    service, SessionLocal, _engine = env
    snapshot = _snapshot(_obs("192.168.1.10"), interfaces=[_interface()])
    good = _result(interfaces=[_iface_snapshot(1, _normal_delta())], ipfix=_ipfix_summary([]))
    service.save_collector_result(good, snapshot)

    failed_ipfix = _ipfix_summary(
        [],
        status="receiver_unavailable",
        healthy=False,
        enabled=True,
        configured=True,
        health_detail="bind failed",
    )
    bad = _result(
        collected_at=T1,
        interfaces=[_iface_snapshot(1, _normal_delta(current=T1))],
        ipfix=failed_ipfix,
        errors=[
            CollectorError(
                stage="ipfix",
                operation="start_receiver",
                status="receiver_unavailable",
                detail="cannot bind UDP receiver: port in use",
            )
        ],
    )
    service.save_collector_result(bad, snapshot)

    with SessionLocal() as session:
        rows = {row.adapter_name: row for row in session.scalars(select(AdapterStatus))}
        ipfix_row = rows["ipfix-flow-receiver"]
        assert ipfix_row.healthy is False
        assert ipfix_row.status == "receiver_unavailable"
        assert "port in use" in ipfix_row.last_error
        assert ipfix_row.last_success_at == T0
        assert ipfix_row.last_checked_at == T1
        payload = str(ipfix_row.config) + str(ipfix_row.capabilities) + str(ipfix_row.last_error)
        assert "change-me" not in payload
        assert "community" not in payload.lower()

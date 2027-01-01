"""Issue 2: inventory collection and refresh are independent of IPFIX (no hardware/network)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.adapters.arp import ArpCacheResult, ArpDiscoveryError
from app.api.app import create_app
from app.core.config import IpfixSettings, SnmpSettings
from app.core.devices import (
    Confidence,
    DeviceObservation,
    DeviceSource,
    merge_observations,
)
from app.db import create_db_engine, create_session_factory
from app.models import CollectionRun
from app.schemas.devices import DeviceInventoryResult
from app.services.collector import Collector
from app.services.inventory import DeviceInventory
from app.services.inventory_snapshot import InventorySnapshotService
from tests.snmp_fakes import install_walk, settings
from tests.test_collector import (
    SNMP_HOST,
    _counter_columns,
    _gateway_info,
    _install_full_snmp,
    _interface_columns,
)
from tests.test_inventory import MAC_A, _physical_columns
from tests.test_ipfix_integration import _flow_datagram, _flow_record
from tests.test_lifecycle import _FakeCollector, _free_udp_port, _wait_until
from tests.test_persistence import T0, _result

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"
DEVICE_A = f"mac:{MAC_A}"
DEVICE_IP = "192.168.1.10"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    import os

    for key in list(os.environ):
        if key.startswith(("HOMENET_IPFIX_", "HOMENET_INVENTORY_")):
            monkeypatch.delenv(key, raising=False)


def _alembic_config(url: str) -> Config:
    config = Config(str(ALEMBIC_INI))
    config.set_main_option("sqlalchemy.url", url)
    return config


def _database(tmp_path, name: str):
    url = f"sqlite:///{(tmp_path / name).as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    return engine, create_session_factory(engine)


def _arp_observation(ip: str = DEVICE_IP, mac: str = MAC_A) -> DeviceObservation:
    return DeviceObservation(
        source=DeviceSource.ARP_CACHE,
        ip_address=ip,
        mac_address=mac,
        confidence=Confidence.HIGH,
        observed_at=T0,
        entry_type="dynamic",
    )


def _device_inventory(observations) -> DeviceInventoryResult:
    devices, conflicts = merge_observations(observations, discovery_timestamp=T0)
    return DeviceInventoryResult(
        collected_at=T0, devices=devices, conflicts=conflicts, sources=[]
    )


def _no_snmp_loader():
    # Missing required SNMP settings -> ValidationError -> SNMP sources not_configured.
    return SnmpSettings.model_validate({})


class _CountingProvider:
    def __init__(self, result: DeviceInventoryResult):
        self.result = result
        self.calls = 0

    async def __call__(self) -> DeviceInventoryResult:
        self.calls += 1
        return self.result


def _real_collector(port: int, inventory_provider) -> Collector:
    ipfix_settings = IpfixSettings(
        _env_file=None,
        enabled=True,
        bind_host="127.0.0.1",
        bind_port=port,
        local_subnets=["192.168.1.0/24"],
        router_addresses=["192.168.1.1"],
    )
    return Collector(
        gateway_detector=_gateway_info,
        settings_loader=lambda: settings(host=SNMP_HOST),
        clock=lambda: T0,
        ipfix_settings_loader=lambda: ipfix_settings,
        inventory_provider=inventory_provider,
    )


def _shared_collector_factory(port: int, holder: dict):
    """Build a real Collector wired to the app's shared inventory snapshot provider."""

    def factory() -> Collector:
        collector = _real_collector(
            port, holder["app"].state.inventory_snapshot_service.provider_for_collector
        )
        holder["collector"] = collector
        return collector

    return factory


def _install_snmp(monkeypatch, resolve_varbind) -> None:
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)


# --- IPFIX disabled + polling enabled: inventory still collected and persisted -------


def test_inventory_from_arp_is_collected_and_persisted_when_ipfix_is_disabled(tmp_path):
    engine, SessionLocal = _database(tmp_path, "arp.db")

    def fake_arp(*, timestamp):
        return ArpCacheResult(observations=[_arp_observation()], method="proc_net_arp")

    async def provider() -> DeviceInventoryResult:
        inventory = DeviceInventory(
            arp_discoverer=fake_arp, settings_loader=_no_snmp_loader, clock=lambda: T0
        )
        return await inventory.collect()

    fake_collector = _FakeCollector([_result(collected_at=T0, ipfix=None)])
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=0.05,
        collector_factory=lambda: fake_collector,
        inventory_provider=provider,
    )
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            payload = client.get("/api/v1/devices").json()
        assert payload["total"] == 1
        assert payload["items"][0]["device_id"] == DEVICE_A
        assert payload["items"][0]["current_ip_addresses"] == [DEVICE_IP]
        assert payload["items"][0]["metadata"]["sources"] == ["arp_cache"]
        # IPFIX really was disabled: no IPFIX section was produced for the run.
        assert fake_collector.results[0].ipfix is None
    finally:
        engine.dispose()


def test_inventory_from_snmp_neighbors_is_collected_and_persisted_when_ipfix_is_disabled(
    monkeypatch, resolve_varbind, tmp_path
):
    install_walk(
        monkeypatch,
        _physical_columns(resolve_varbind, {(2, DEVICE_IP): (MAC_A, 3)}),
    )

    def empty_arp(*, timestamp):
        return ArpCacheResult(observations=[], method="proc_net_arp")

    async def provider() -> DeviceInventoryResult:
        inventory = DeviceInventory(
            arp_discoverer=empty_arp,
            settings_loader=lambda: SnmpSettings.model_validate(
                {"host": SNMP_HOST, "version": "2c", "community": "test-community"}
            ),
            clock=lambda: T0,
        )
        return await inventory.collect()

    fake_collector = _FakeCollector([_result(collected_at=T0, ipfix=None)])
    engine, SessionLocal = _database(tmp_path, "neighbors.db")
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=0.05,
        collector_factory=lambda: fake_collector,
        inventory_provider=provider,
    )
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            payload = client.get("/api/v1/devices").json()
        assert payload["total"] == 1
        assert payload["items"][0]["device_id"] == DEVICE_A
        assert payload["items"][0]["current_ip_addresses"] == [DEVICE_IP]
        assert payload["items"][0]["metadata"]["sources"] == ["snmp_ip_net_to_physical"]
    finally:
        engine.dispose()


# --- IPFIX enabled + polling enabled: Collector and Persistence share one snapshot ---


def test_ipfix_enabled_collector_and_persistence_use_the_same_shared_snapshot(
    monkeypatch, resolve_varbind, tmp_path
):
    _install_snmp(monkeypatch, resolve_varbind)
    port = _free_udp_port()
    provider = _CountingProvider(_device_inventory([_arp_observation()]))
    engine, SessionLocal = _database(tmp_path, "shared.db")
    holder: dict = {}

    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=_shared_collector_factory(port, holder),
        inventory_provider=provider,
        inventory_refresh_seconds=300.0,
    )
    holder["app"] = app
    try:
        with TestClient(app) as client:
            collector = holder["collector"]
            adapter = collector._ipfix_adapter
            assert adapter is not None and adapter.receiver.running is True
            # Feed one valid flow before the first collection pass.
            adapter.feed(
                _flow_datagram(records=[_flow_record(1000)]),
                address="192.0.2.10",
                port=4739,
                now=T0,
            )
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            devices = client.get("/api/v1/devices").json()
            history = client.get(
                "/api/v1/traffic/history", params={"measurement_scope": "device", "source": "ipfix"}
            ).json()
        # One inventory refresh for the cycle; the Collector reused the shared snapshot.
        assert provider.calls == 1
        assert devices["total"] == 1
        assert devices["items"][0]["device_id"] == DEVICE_A
        assert [item.device_id for item in collector._ipfix_devices] == [DEVICE_A]
        # The IPFIX sample was attributed using the same shared snapshot and persisted.
        assert history["total"] == 1
        assert history["items"][0]["device_id"] == DEVICE_A
        assert history["items"][0]["bytes"] == 1000
        with SessionLocal() as session:
            run = session.query(CollectionRun).order_by(CollectionRun.id.desc()).first()
            ipfix_meta = run.metadata_json["ipfix"]
        assert ipfix_meta["inventory"]["device_count"] == 1
        assert ipfix_meta["inventory"]["refreshed_this_pass"] is True
    finally:
        engine.dispose()


# --- Refresh interval enforcement -----------------------------------------------------


def test_inventory_refresh_respects_configured_interval_across_polling_cycles(tmp_path):
    engine, SessionLocal = _database(tmp_path, "interval.db")
    clock = {"now": T0}
    provider = _CountingProvider(_device_inventory([_arp_observation()]))
    fake_collector = _FakeCollector([_result(collected_at=T0, ipfix=None)])
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: clock["now"],
        poll_enabled=True,
        poll_interval_seconds=0.02,
        collector_factory=lambda: fake_collector,
        inventory_provider=provider,
        inventory_refresh_seconds=60.0,
    )
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: fake_collector.collect_calls >= 3)
            # Many polling cycles within the interval do not re-run inventory collection.
            assert provider.calls == 1
            clock["now"] = T0 + timedelta(seconds=61)
            assert _wait_until(lambda: provider.calls == 2)
            assert client.get("/api/v1/devices").json()["total"] == 1
    finally:
        engine.dispose()


async def test_inventory_snapshot_service_refresh_interval_boundaries():
    provider = _CountingProvider(_device_inventory([_arp_observation()]))
    service = InventorySnapshotService(
        provider=provider, refresh_interval_seconds=60.0, clock=lambda: T0
    )

    await service.get_inventory_result(now=T0)
    assert provider.calls == 1
    assert service.refresh_count == 1
    assert service.is_refresh_due(now=T0) is False
    assert service.is_refresh_due(now=T0 + timedelta(seconds=59)) is False

    await service.get_inventory_result(now=T0 + timedelta(seconds=59))
    assert provider.calls == 1

    assert service.is_refresh_due(now=T0 + timedelta(seconds=60)) is True
    await service.get_inventory_result(now=T0 + timedelta(seconds=60))
    assert provider.calls == 2
    assert service.refresh_count == 2
    assert service.refreshed_at == T0 + timedelta(seconds=60)
    assert service.is_refresh_due(now=T0 + timedelta(seconds=60)) is False


# --- No duplicate inventory refresh within a single polling cycle --------------------


def test_no_duplicate_inventory_refresh_within_one_cycle_with_ipfix_enabled(
    monkeypatch, resolve_varbind, tmp_path
):
    _install_snmp(monkeypatch, resolve_varbind)
    port = _free_udp_port()
    provider = _CountingProvider(_device_inventory([_arp_observation()]))
    engine, SessionLocal = _database(tmp_path, "no-duplicate.db")
    holder: dict = {}
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=_shared_collector_factory(port, holder),
        inventory_provider=provider,
        inventory_refresh_seconds=300.0,
    )
    holder["app"] = app
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            with SessionLocal() as session:
                assert session.query(CollectionRun).count() == 1
        # Collector's IPFIX inventory provider reads the shared snapshot: one refresh total.
        assert provider.calls == 1
        assert app.state.inventory_snapshot_service.refresh_count == 1
    finally:
        engine.dispose()


def test_no_duplicate_inventory_refresh_within_one_cycle_with_ipfix_disabled(tmp_path):
    engine, SessionLocal = _database(tmp_path, "no-duplicate-disabled.db")
    provider = _CountingProvider(_device_inventory([_arp_observation()]))
    fake_collector = _FakeCollector([_result(collected_at=T0, ipfix=None)])
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=lambda: fake_collector,
        inventory_provider=provider,
        inventory_refresh_seconds=300.0,
    )
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
        assert provider.calls == 1
        assert app.state.inventory_snapshot_service.refresh_count == 1
    finally:
        engine.dispose()


# --- One unavailable source preserves the other source's observations ----------------


def test_unavailable_arp_source_preserves_snmp_neighbor_observations(
    monkeypatch, resolve_varbind, tmp_path
):
    install_walk(
        monkeypatch,
        _physical_columns(resolve_varbind, {(2, DEVICE_IP): (MAC_A, 3)}),
    )

    def failing_arp(*, timestamp):
        raise ArpDiscoveryError("arp cache unavailable")

    async def provider() -> DeviceInventoryResult:
        inventory = DeviceInventory(
            arp_discoverer=failing_arp,
            settings_loader=lambda: SnmpSettings.model_validate(
                {"host": SNMP_HOST, "version": "2c", "community": "test-community"}
            ),
            clock=lambda: T0,
        )
        return await inventory.collect()

    engine, SessionLocal = _database(tmp_path, "arp-failure.db")
    fake_collector = _FakeCollector([_result(collected_at=T0, ipfix=None)])
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=lambda: fake_collector,
        inventory_provider=provider,
    )
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            payload = client.get("/api/v1/devices").json()
        assert payload["total"] == 1
        assert payload["items"][0]["device_id"] == DEVICE_A
        assert payload["items"][0]["metadata"]["sources"] == ["snmp_ip_net_to_physical"]
        with SessionLocal() as session:
            run = session.query(CollectionRun).order_by(CollectionRun.id.desc()).first()
            sources = {item["source"]: item["status"] for item in run.metadata_json["snapshot_sources"]}
        assert sources["arp_cache"] == "error"
        assert sources["snmp_ip_net_to_physical"] == "ok"
    finally:
        engine.dispose()


def test_unavailable_snmp_source_preserves_arp_observations(tmp_path):
    def fake_arp(*, timestamp):
        return ArpCacheResult(observations=[_arp_observation()], method="proc_net_arp")

    async def provider() -> DeviceInventoryResult:
        inventory = DeviceInventory(
            arp_discoverer=fake_arp, settings_loader=_no_snmp_loader, clock=lambda: T0
        )
        return await inventory.collect()

    engine, SessionLocal = _database(tmp_path, "snmp-unavailable.db")
    fake_collector = _FakeCollector([_result(collected_at=T0, ipfix=None)])
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=lambda: fake_collector,
        inventory_provider=provider,
    )
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            payload = client.get("/api/v1/devices").json()
        assert payload["total"] == 1
        assert payload["items"][0]["device_id"] == DEVICE_A
        assert payload["items"][0]["metadata"]["sources"] == ["arp_cache"]
    finally:
        engine.dispose()


# --- Shared inventory interval configuration (independent of IPFIX) ------------------


def test_inventory_settings_default_and_legacy_fallback(monkeypatch):
    from app.core.config import InventorySettings, load_inventory_settings

    assert load_inventory_settings().refresh_seconds == 300.0

    monkeypatch.setenv("HOMENET_IPFIX_INVENTORY_REFRESH_SECONDS", "45")
    assert InventorySettings(_env_file=None).refresh_seconds == 45.0

    monkeypatch.setenv("HOMENET_INVENTORY_REFRESH_SECONDS", "20")
    assert InventorySettings(_env_file=None).refresh_seconds == 20.0

    with pytest.raises(Exception):
        InventorySettings(_env_file=None, refresh_seconds=0)

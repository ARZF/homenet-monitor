"""Issue 1: live IPFIX runtime status semantics in the API (no real exporter/hardware)."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.core.config import IpfixSettings
from app.db import create_db_engine, create_session_factory
from app.schemas.devices import DeviceInventoryResult
from app.services.collector import Collector
from app.services.persistence import PersistenceService
from tests.snmp_fakes import settings
from tests.test_collector import (
    SNMP_HOST,
    _counter_columns,
    _gateway_info,
    _install_full_snmp,
    _interface_columns,
)
from tests.test_ipfix_integration import _flow_datagram, _flow_record
from tests.test_lifecycle import _free_udp_port, _wait_until
from tests.test_persistence import T0, _ipfix_summary, _obs, _result, _snapshot

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"
DEVICE_A = "mac:a8:bb:cc:dd:ee:01"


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


def _database(tmp_path, name: str = "ipfix-status.db"):
    url = f"sqlite:///{(tmp_path / name).as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    return engine, create_session_factory(engine)


async def _empty_inventory() -> DeviceInventoryResult:
    return DeviceInventoryResult(collected_at=T0, devices=[])


def _set_enabled_env(monkeypatch, port: int) -> None:
    monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "true")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", str(port))
    monkeypatch.setenv("HOMENET_IPFIX_LOCAL_SUBNETS", "192.168.1.0/24")


def _ipfix_settings(port: int) -> IpfixSettings:
    return IpfixSettings(
        _env_file=None,
        enabled=True,
        bind_host="127.0.0.1",
        bind_port=port,
        local_subnets=["192.168.1.0/24"],
        router_addresses=["192.168.1.1"],
    )


def _seed_previous_run(SessionLocal) -> None:
    """Persist an IPFIX status as a previous application run would have left it."""
    persistence = PersistenceService(SessionLocal)
    summary = _ipfix_summary([], status="traffic_observed_exact", health_detail="previous run")
    persistence.save_collector_result(
        _result(collected_at=T0, ipfix=summary),
        _snapshot(_obs("192.168.1.10", observed_at=T0), collected_at=T0),
    )


def _install_snmp(monkeypatch, resolve_varbind) -> None:
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)


def _real_collector(port: int, inventory_provider) -> Collector:
    return Collector(
        gateway_detector=_gateway_info,
        settings_loader=lambda: settings(host=SNMP_HOST),
        clock=lambda: T0,
        ipfix_settings_loader=lambda: _ipfix_settings(port),
        inventory_provider=inventory_provider,
    )


def test_ipfix_disabled_and_api_polling_disabled_reports_disabled(tmp_path):
    engine, SessionLocal = _database(tmp_path, "disabled.db")
    try:
        app = create_app(
            engine=engine,
            session_factory=SessionLocal,
            clock=lambda: T0,
            poll_enabled=False,
        )
        with TestClient(app) as client:
            payload = client.get("/api/v1/adapters/ipfix/status").json()
        assert payload["status"] == "disabled"
        assert payload["config_state"] == "disabled"
        assert payload["runtime_state"] == "disabled"
        assert payload["enabled"] is False and payload["configured"] is False
        assert payload["healthy"] is False
        assert payload["traffic_observed"] is False
        assert payload["last_persisted"] is None
    finally:
        engine.dispose()


def test_ipfix_enabled_and_api_polling_disabled_reports_configured_not_started(
    monkeypatch, tmp_path
):
    port = _free_udp_port()
    _set_enabled_env(monkeypatch, port)
    engine, SessionLocal = _database(tmp_path, "not-started.db")
    try:
        app = create_app(
            engine=engine,
            session_factory=SessionLocal,
            clock=lambda: T0,
            poll_enabled=False,
        )
        with TestClient(app) as client:
            payload = client.get("/api/v1/adapters/ipfix/status").json()
            # Reporting status must never start the receiver when polling is disabled.
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                probe.bind(("127.0.0.1", port))
            finally:
                probe.close()
        assert payload["status"] == "configured_not_started"
        assert payload["config_state"] == "configured"
        assert payload["runtime_state"] == "not_started"
        assert payload["enabled"] is True and payload["configured"] is True
        assert payload["healthy"] is False
        assert payload["traffic_observed"] is None
        assert payload["config"]["bind_port"] == port
        assert app.state.collector is None
    finally:
        engine.dispose()


def test_ipfix_enabled_and_polling_enabled_before_and_after_a_valid_flow(
    monkeypatch, resolve_varbind, tmp_path
):
    _install_snmp(monkeypatch, resolve_varbind)
    port = _free_udp_port()
    engine, SessionLocal = _database(tmp_path, "listening.db")
    holder: dict[str, Collector] = {}

    def collector_factory() -> Collector:
        collector = _real_collector(port, _empty_inventory)
        holder["collector"] = collector
        return collector

    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=collector_factory,
        inventory_provider=_empty_inventory,
    )
    try:
        with TestClient(app) as client:
            collector = holder["collector"]
            assert collector._ipfix_adapter is not None
            assert collector._ipfix_adapter.receiver.running is True

            listening = client.get("/api/v1/adapters/ipfix/status").json()
            assert listening["status"] == "listening_no_traffic"
            assert listening["runtime_state"] == "listening"
            assert listening["healthy"] is True
            assert listening["traffic_observed"] is False

            # A record that is decoded but rejected (LAN-local) is not acceptable traffic.
            adapter = collector._ipfix_adapter
            adapter.feed(
                _flow_datagram(
                    records=[_flow_record(100, src="192.168.1.10", dst="192.168.1.20")]
                ),
                address="192.0.2.10",
                port=4739,
                now=T0,
            )
            assert adapter.flows_seen == 1 and adapter.flows_eligible == 0
            still_listening = client.get("/api/v1/adapters/ipfix/status").json()
            assert still_listening["status"] == "listening_no_traffic"
            assert still_listening["traffic_observed"] is False

            # One valid and processable flow is observed.
            adapter.feed(
                _flow_datagram(records=[_flow_record(1000)]),
                address="192.0.2.10",
                port=4739,
                now=T0,
            )
            assert adapter.flows_eligible == 1
            observed = client.get("/api/v1/adapters/ipfix/status").json()
            assert observed["status"] == "traffic_observed"
            assert observed["runtime_state"] == "listening"
            assert observed["healthy"] is True
            assert observed["traffic_observed"] is True
    finally:
        engine.dispose()


def test_ipfix_receiver_startup_failure_is_reported_as_receiver_unavailable(
    monkeypatch, resolve_varbind, tmp_path
):
    _install_snmp(monkeypatch, resolve_varbind)
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("127.0.0.1", 0))
    port = blocker.getsockname()[1]
    engine, SessionLocal = _database(tmp_path, "startup-failure.db")
    try:
        app = create_app(
            engine=engine,
            session_factory=SessionLocal,
            clock=lambda: T0,
            poll_enabled=True,
            poll_interval_seconds=10,
            collector_factory=lambda: _real_collector(port, _empty_inventory),
            inventory_provider=_empty_inventory,
        )
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            payload = client.get("/api/v1/adapters/ipfix/status").json()
        assert payload["status"] == "receiver_unavailable"
        assert payload["config_state"] == "configured"
        assert payload["runtime_state"] == "unavailable"
        assert payload["healthy"] is False
        assert payload["traffic_observed"] is None
        assert "cannot bind UDP receiver" in payload["last_error"]
    finally:
        blocker.close()
        engine.dispose()


def test_persisted_status_from_previous_run_is_never_the_live_status(monkeypatch, tmp_path):
    port = _free_udp_port()
    _set_enabled_env(monkeypatch, port)
    engine, SessionLocal = _database(tmp_path, "previous-run.db")
    try:
        _seed_previous_run(SessionLocal)
        app = create_app(
            engine=engine,
            session_factory=SessionLocal,
            clock=lambda: T0,
            poll_enabled=False,
        )
        with TestClient(app) as client:
            payload = client.get("/api/v1/adapters/ipfix/status").json()
        # Current configuration enables IPFIX but no receiver has started in this process.
        assert payload["status"] == "configured_not_started"
        assert payload["enabled"] is True and payload["configured"] is True
        assert payload["healthy"] is False
        assert payload["traffic_observed"] is None
        assert payload["last_error"] is None
        # The previous run's persisted status is exposed only as labelled history.
        persisted = payload["last_persisted"]
        assert persisted["status"] == "traffic_observed_exact"
        assert persisted["healthy"] is True
        assert persisted["note"]
        assert persisted["collection_run_id"] is not None
    finally:
        engine.dispose()


def test_persisted_status_is_ignored_when_ipfix_is_disabled_in_current_config(tmp_path):
    engine, SessionLocal = _database(tmp_path, "disabled-previous.db")
    try:
        _seed_previous_run(SessionLocal)
        app = create_app(
            engine=engine,
            session_factory=SessionLocal,
            clock=lambda: T0,
            poll_enabled=False,
        )
        with TestClient(app) as client:
            payload = client.get("/api/v1/adapters/ipfix/status").json()
        assert payload["status"] == "disabled"
        assert payload["enabled"] is False and payload["configured"] is False
        assert payload["last_persisted"]["status"] == "traffic_observed_exact"
    finally:
        engine.dispose()


def test_invalid_ipfix_configuration_reports_configuration_error_without_values(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "true")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", "not-a-port")
    engine, SessionLocal = _database(tmp_path, "config-error.db")
    try:
        app = create_app(
            engine=engine,
            session_factory=SessionLocal,
            clock=lambda: T0,
            poll_enabled=False,
        )
        with TestClient(app) as client:
            payload = client.get("/api/v1/adapters/ipfix/status").json()
        assert payload["status"] == "configuration_error"
        assert payload["config_state"] == "configuration_error"
        assert payload["configured"] is False
        assert payload["config"] is None
        assert "HOMENET_IPFIX_BIND_PORT" in payload["last_error"]
        assert "not-a-port" not in payload["last_error"]
    finally:
        engine.dispose()

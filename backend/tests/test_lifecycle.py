"""Stage 4 FastAPI lifespan/polling tests with synthetic data and temporary DB."""

from __future__ import annotations

import asyncio
import socket
import time
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.adapters.snmp.errors import HealthStatus
from app.api.app import create_app
from app.core.config import IpfixSettings
from app.db import create_db_engine, create_session_factory
from app.models import CollectionRun, Interface, TrafficSample
from app.schemas.devices import DeviceInventoryResult
from app.services.collector import Collector
from app.services.persistence import PersistenceError
from tests.snmp_fakes import settings
from tests.test_collector import (
    SNMP_HOST,
    _gateway_info,
    _install_full_snmp,
    _interface_columns,
    _counter_columns,
    T0 as SNMP_T0,
)
from tests.test_persistence import (
    T0,
    T1,
    _iface_snapshot,
    _normal_delta,
    _result,
)

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


def _alembic_config(url: str) -> Config:
    config = Config(str(ALEMBIC_INI))
    config.set_main_option("sqlalchemy.url", url)
    return config


@pytest.fixture
def db(tmp_path):
    url = f"sqlite:///{(tmp_path / 'lifecycle.db').as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    SessionLocal = create_session_factory(engine)
    yield url, engine, SessionLocal
    engine.dispose()


def _wait_until(predicate, *, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


def _free_udp_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


async def _empty_inventory() -> DeviceInventoryResult:
    return DeviceInventoryResult(collected_at=T0, devices=[])


class _FakeCollector:
    def __init__(
        self,
        results=(),
        *,
        start_error: Exception | None = None,
        collect_error: Exception | None = None,
        first_collect_error: Exception | None = None,
        delay: float = 0.0,
    ) -> None:
        self.results = list(results)
        self.start_error = start_error
        self.collect_error = collect_error
        self.first_collect_error = first_collect_error
        self.delay = delay
        self.start_calls = 0
        self.stop_calls = 0
        self.collect_calls = 0

    async def start(self) -> None:
        self.start_calls += 1
        if self.start_error is not None:
            raise self.start_error

    async def stop(self) -> None:
        self.stop_calls += 1

    async def collect(self):
        self.collect_calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.first_collect_error is not None and self.collect_calls == 1:
            raise self.first_collect_error
        if self.collect_error is not None:
            raise self.collect_error
        index = min(self.collect_calls - 1, len(self.results) - 1)
        return self.results[index]


def test_imported_app_has_no_collector_task_or_open_resources():
    from app.api.app import app

    assert app.state.collector is None
    assert app.state.poll_task is None
    assert app.state.persistence_service is None


def test_polling_disabled_does_not_create_collector_or_start_ipfix_receiver(monkeypatch, db):
    _url, engine, SessionLocal = db
    port = _free_udp_port()
    monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "true")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", str(port))
    monkeypatch.setenv("HOMENET_IPFIX_LOCAL_SUBNETS", "10.0.0.0/24")
    factory_calls: list[int] = []

    def factory():
        factory_calls.append(1)
        raise AssertionError("collector must not be created while polling is disabled")

    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        poll_enabled=False,
        collector_factory=factory,
    )
    with TestClient(app) as client:
        assert app.state.collector is None
        assert app.state.poll_task is None
        payload = client.get("/api/v1/status").json()
        assert payload["polling"]["enabled"] is False
        assert payload["polling"]["running"] is False
        assert payload["last_collection_run"] is None

    assert factory_calls == []
    # No receiver socket was opened on the configured IPFIX port.
    check = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        check.bind(("127.0.0.1", port))
    finally:
        check.close()


def test_polling_enabled_starts_collector_once_persists_result_and_stops_cleanly(db):
    _url, engine, SessionLocal = db
    result = _result(
        collected_at=T0,
        interfaces=[_iface_snapshot(1, _normal_delta(current=T0))],
    )
    fake = _FakeCollector([result])
    factory_calls: list[int] = []

    def factory():
        factory_calls.append(1)
        return fake

    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=0.05,
        collector_factory=factory,
        inventory_provider=_empty_inventory,
    )
    with TestClient(app) as client:
        assert _wait_until(lambda: fake.collect_calls >= 2)
        assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
        # Multiple cycles reuse the single Collector/start (no duplicate receiver/task).
        assert factory_calls == [1]
        assert fake.start_calls == 1
        assert fake.stop_calls == 0
        assert app.state.poll_task is not None and not app.state.poll_task.done()

        payload = client.get("/api/v1/status").json()
        assert payload["status"] == "ok"
        assert payload["polling"]["enabled"] is True
        assert payload["polling"]["running"] is True
        assert payload["polling"]["interval_seconds"] == 0.05
        assert payload["polling"]["last_attempt_at"] is not None
        assert payload["polling"]["last_success_at"] is not None
        assert payload["polling"]["last_error"] is None
        assert payload["last_collection_run"]["trigger"] == "api_poll"
        assert payload["last_collection_run"]["status"] == "success"
        assert payload["last_persistence_error"] is None

    assert fake.stop_calls == 1
    assert app.state.poll_task is None
    assert app.state.collector is None
    assert app.state.polling_state["running"] is False
    with SessionLocal() as session:
        assert int(session.scalar(select(func.count()).select_from(CollectionRun))) == 1
        assert int(session.scalar(select(func.count()).select_from(TrafficSample))) == 2
        assert int(session.scalar(select(func.count()).select_from(Interface))) == 1


def test_polling_collection_error_does_not_kill_task_and_next_cycle_recovers(db):
    _url, engine, SessionLocal = db
    result = _result(collected_at=T0)
    fake = _FakeCollector([result], first_collect_error=RuntimeError("first cycle boom"))
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=0.05,
        collector_factory=lambda: fake,
        inventory_provider=_empty_inventory,
    )
    with TestClient(app) as client:
        assert _wait_until(lambda: fake.collect_calls >= 2)
        assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
        assert app.state.poll_task is not None and not app.state.poll_task.done()
        payload = client.get("/api/v1/status").json()
        assert payload["status"] == "ok"
        assert payload["last_collection_run"] is not None
        assert payload["polling"]["last_error"] is None
    assert fake.stop_calls == 1


def test_polling_persistence_failure_is_reported_and_task_keeps_running(db):
    _url, engine, SessionLocal = db
    result = _result(collected_at=T0)

    class _FailingPersistence:
        def __init__(self):
            self.calls = 0

        def save_collector_result(self, *args, **kwargs):
            self.calls += 1
            raise PersistenceError("disk full simulated")

    failing = _FailingPersistence()
    fake = _FakeCollector([result])
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=0.05,
        collector_factory=lambda: fake,
        inventory_provider=_empty_inventory,
        persistence_service=failing,
    )
    with TestClient(app) as client:
        assert _wait_until(lambda: failing.calls >= 2)
        assert fake.collect_calls >= 2
        assert app.state.poll_task is not None and not app.state.poll_task.done()
        payload = client.get("/api/v1/status").json()
        assert payload["status"] == "degraded"
        assert "persistence failed" in payload["last_persistence_error"]
        assert "disk full simulated" in payload["last_persistence_error"]
        assert payload["last_collection_run"] is None
        assert payload["polling"]["last_error"] is not None
    assert fake.stop_calls == 1
    with SessionLocal() as session:
        assert session.scalar(select(func.count()).select_from(CollectionRun)) == 0


def test_collector_startup_failure_does_not_stop_api(db):
    _url, engine, SessionLocal = db
    fake = _FakeCollector(
        [_result(collected_at=T0)],
        start_error=RuntimeError("receiver startup boom"),
        collect_error=RuntimeError("collect boom"),
    )
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=lambda: fake,
        inventory_provider=_empty_inventory,
    )
    with TestClient(app) as client:
        assert _wait_until(lambda: fake.collect_calls >= 1)
        assert _wait_until(lambda: app.state.polling_state["last_error"] is not None)
        response = client.get("/api/v1/status")
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "degraded"
        assert payload["database"]["status"] == "ok"
        assert "collect boom" in payload["polling"]["last_error"]
    assert fake.stop_calls == 1


def test_shutdown_cancels_polling_task_quickly_and_is_idempotent(db):
    _url, engine, SessionLocal = db
    fake = _FakeCollector([_result(collected_at=T0)], delay=10.0)
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=lambda: fake,
        inventory_provider=_empty_inventory,
    )
    started = time.monotonic()
    with TestClient(app) as client:
        assert _wait_until(lambda: fake.collect_calls >= 1)
        assert client.get("/api/v1/status").status_code == 200
    elapsed = time.monotonic() - started
    assert elapsed < 3.0
    assert fake.stop_calls == 1
    assert app.state.poll_task is None
    assert app.state.collector is None
    assert app.state.polling_state["running"] is False
    # Cleanup is idempotent: a second call does nothing and never re-stops.
    asyncio.run(app.state.shutdown_cleanup())
    assert fake.stop_calls == 1


def test_real_collector_ipfix_receiver_lifespan_and_cleanup(monkeypatch, resolve_varbind, tmp_path):
    from tests.test_persistence import _obs
    from tests.test_collector import _system_responses  # noqa: F401

    url = f"sqlite:///{(tmp_path / 'real-lifecycle.db').as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    port = _free_udp_port()
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)
    ipfix_settings = IpfixSettings(
        _env_file=None,
        enabled=True,
        bind_host="127.0.0.1",
        bind_port=port,
        local_subnets=["192.168.1.0/24"],
        router_addresses=["192.168.1.1"],
    )
    holder: dict[str, Collector] = {}

    async def inventory_provider() -> DeviceInventoryResult:
        return DeviceInventoryResult(collected_at=T0, devices=[])

    def collector_factory() -> Collector:
        collector = Collector(
            gateway_detector=_gateway_info,
            settings_loader=lambda: settings(host=SNMP_HOST),
            clock=lambda: T0,
            ipfix_settings_loader=lambda: ipfix_settings,
            inventory_provider=inventory_provider,
        )
        holder["collector"] = collector
        return collector

    app = create_app(
        engine=engine,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=collector_factory,
        inventory_provider=inventory_provider,
    )
    try:
        with TestClient(app) as client:
            collector = holder["collector"]
            assert collector._ipfix_adapter is not None
            assert collector._ipfix_adapter.receiver.running is True
            assert collector._ipfix_adapter.receiver.local_address[1] == port
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            payload = client.get("/api/v1/status").json()
            assert payload["last_collection_run"] is not None
            assert payload["last_collection_run"]["status"] == "success"
            assert payload["last_collection_run"]["ipfix_status"] == "receiver_healthy_no_attributable_traffic"
            assert payload["polling"]["running"] is True
        assert collector._ipfix_adapter.receiver.running is False
        # Receiver socket released on shutdown.
        check = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            check.bind(("127.0.0.1", port))
        finally:
            check.close()
    finally:
        engine.dispose()


def test_real_ipfix_startup_failure_does_not_stop_api_and_is_reported(
    monkeypatch, resolve_varbind, tmp_path
):
    url = f"sqlite:///{(tmp_path / 'conflict-lifecycle.db').as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("127.0.0.1", 0))
    port = blocker.getsockname()[1]
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)
    ipfix_settings = IpfixSettings(
        _env_file=None,
        enabled=True,
        bind_host="127.0.0.1",
        bind_port=port,
        local_subnets=["192.168.1.0/24"],
        router_addresses=["192.168.1.1"],
    )

    async def inventory_provider():
        return DeviceInventoryResult(collected_at=T0, devices=[])

    def collector_factory() -> Collector:
        return Collector(
            gateway_detector=_gateway_info,
            settings_loader=lambda: settings(host=SNMP_HOST),
            clock=lambda: T0,
            ipfix_settings_loader=lambda: ipfix_settings,
            inventory_provider=inventory_provider,
        )

    app = create_app(
        engine=engine,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=collector_factory,
        inventory_provider=inventory_provider,
    )
    try:
        with TestClient(app) as client:
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            status_payload = client.get("/api/v1/status").json()
            assert status_payload["last_collection_run"]["status"] == "partial"
            assert status_payload["last_collection_run"]["ipfix_status"] == "receiver_unavailable"
            ipfix_status = client.get("/api/v1/adapters/ipfix/status").json()
            assert ipfix_status["status"] == "receiver_unavailable"
            assert ipfix_status["healthy"] is False
            assert "cannot bind UDP receiver" in ipfix_status["last_error"]
    finally:
        blocker.close()
        engine.dispose()


def test_real_collector_with_ipfix_disabled_and_polling_enabled_creates_no_receiver(
    monkeypatch, resolve_varbind, tmp_path
):
    url = f"sqlite:///{(tmp_path / 'ipfix-disabled.db').as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    port = _free_udp_port()
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 1000}, {1: 2000}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)
    disabled_ipfix = IpfixSettings(_env_file=None, enabled=False, bind_port=port)
    holder: dict[str, Collector] = {}

    async def inventory_provider():
        return DeviceInventoryResult(collected_at=T0, devices=[])

    def collector_factory() -> Collector:
        collector = Collector(
            gateway_detector=_gateway_info,
            settings_loader=lambda: settings(host=SNMP_HOST),
            clock=lambda: T0,
            ipfix_settings_loader=lambda: disabled_ipfix,
            inventory_provider=inventory_provider,
        )
        holder["collector"] = collector
        return collector

    app = create_app(
        engine=engine,
        clock=lambda: T0,
        poll_enabled=True,
        poll_interval_seconds=10,
        collector_factory=collector_factory,
        inventory_provider=inventory_provider,
    )
    try:
        with TestClient(app) as client:
            collector = holder["collector"]
            assert collector._ipfix_adapter is None
            assert _wait_until(lambda: app.state.polling_state["last_success_at"] is not None)
            payload = client.get("/api/v1/status").json()
            assert payload["last_collection_run"]["ipfix_status"] == "disabled"
            ipfix_status = client.get("/api/v1/adapters/ipfix/status").json()
            assert ipfix_status["status"] == "disabled"
            assert ipfix_status["enabled"] is False
        check = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            check.bind(("127.0.0.1", port))
        finally:
            check.close()
    finally:
        engine.dispose()

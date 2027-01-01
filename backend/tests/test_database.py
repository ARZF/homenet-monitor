"""Stage 1 database tests: settings, SQLite PRAGMAs, Alembic migration and schema constraints."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session

from app.core.config import BACKEND_DIR, DEFAULT_DB_PATH, DatabaseSettings, load_database_settings
from app.db import Base, create_db_engine, create_session_factory, describe_database, resolve_database_url
from app.db.types import UTCDateTime
from app.models import AdapterStatus, CollectionRun, Device, DeviceIpHistory, Interface, TrafficSample

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


def _alembic_config(url: str) -> Config:
    config = Config(str(ALEMBIC_INI))
    config.set_main_option("sqlalchemy.url", url)
    return config


@pytest.fixture
def migrated(tmp_path):
    db_path = tmp_path / "homenet-test.db"
    url = f"sqlite:///{db_path.as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    yield engine, url, db_path
    engine.dispose()


def _device(**overrides) -> Device:
    values = dict(
        device_id="mac:a8:bb:cc:dd:ee:01",
        mac_address="a8:bb:cc:dd:ee:01",
        hostname="laptop",
        vendor=None,
        first_seen=T0,
        last_seen=None,
        identity_confidence="high",
        mac_locally_administered=False,
        metadata_json={"sources": ["arp_cache"]},
    )
    values.update(overrides)
    return Device(**values)


def test_default_database_path_is_resolved_relative_to_backend_not_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = DatabaseSettings(_env_file=None)

    assert settings.db_url.startswith("sqlite:///")
    assert DEFAULT_DB_PATH == (BACKEND_DIR / "data" / "homenet.db").resolve()
    resolved = resolve_database_url(settings.db_url)
    assert Path(make_url(resolved).database) == DEFAULT_DB_PATH
    assert Path(describe_database(settings.db_url)) == DEFAULT_DB_PATH
    assert load_database_settings().db_url == settings.db_url


def test_relative_sqlite_url_resolves_relative_to_backend(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    url = resolve_database_url("sqlite:///relative/test.db")
    assert Path(make_url(url).database) == (BACKEND_DIR / "relative" / "test.db").resolve()
    assert resolve_database_url("sqlite:///:memory:") == "sqlite:///:memory:"
    assert Path(describe_database("sqlite:///D:/data/test.db")) == Path("D:/data/test.db")


def test_sqlite_engine_applies_pragmas(tmp_path):
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'nested' / 'db.sqlite').as_posix()}")
    try:
        assert (tmp_path / "nested").is_dir()
        with engine.connect() as connection:
            assert connection.execute(text("PRAGMA journal_mode")).scalar_one().lower() == "wal"
            assert int(connection.execute(text("PRAGMA busy_timeout")).scalar_one()) == 30000
            assert int(connection.execute(text("PRAGMA foreign_keys")).scalar_one()) == 1
            assert int(connection.execute(text("PRAGMA synchronous")).scalar_one()) == 1
    finally:
        engine.dispose()


def test_alembic_upgrade_creates_schema_indexes_and_constraints(migrated):
    engine, url, _db_path = migrated
    inspector = inspect(engine)
    assert set(inspector.get_table_names()) == {
        "alembic_version",
        "adapter_status",
        "collection_runs",
        "daily_usage",
        "device_ip_history",
        "devices",
        "interfaces",
        "traffic_samples",
    }
    with engine.connect() as connection:
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0001_initial"

    device_indexes = {index["name"] for index in inspector.get_indexes("device_ip_history")}
    assert {
        "ix_device_ip_history_ip_address",
        "ix_device_ip_history_ip_last_seen",
        "ix_device_ip_history_device_ip_first_seen",
        "ix_device_ip_history_active",
    } <= device_indexes
    assert "uq_interfaces_agent_index" in {
        item["name"] for item in inspector.get_unique_constraints("interfaces")
    }
    sample_indexes = {index["name"] for index in inspector.get_indexes("traffic_samples")}
    assert {
        "ix_traffic_samples_timestamp",
        "ix_traffic_samples_device_timestamp",
        "ix_traffic_samples_interface_timestamp",
        "ix_traffic_samples_scope_source_reliability_timestamp",
    } <= sample_indexes
    # No (device_id, ip_address, source) uniqueness on IP history periods.
    history_uniques = inspector.get_unique_constraints("device_ip_history")
    assert history_uniques == []
    assert inspector.get_unique_constraints("adapter_status")[0]["column_names"] == ["adapter_name"]

    # Downgrade removes all domain tables.
    command.downgrade(_alembic_config(url), "base")
    inspector = inspect(create_db_engine(url))
    assert set(inspector.get_table_names()) == {"alembic_version"}


def test_models_roundtrip_and_utc_timestamps(migrated):
    engine, _url, _path = migrated
    SessionLocal = create_session_factory(engine)
    with SessionLocal() as session:
        device = _device()
        interface = Interface(
            agent_key="192.0.2.1:161",
            interface_index=1,
            name="eth0",
            description="LAN",
            mac_address="a8:bb:cc:dd:ee:fe",
            interface_type=6,
            first_seen=T0,
            last_seen=T0,
        )
        run = CollectionRun(
            run_key="a" * 64,
            started_at=T0,
            finished_at=T0,
            status="success",
            complete=True,
            snmp_status="ok",
            ipfix_status="disabled",
            trigger="poll",
            warnings=[],
            errors=[],
            metadata_json={"note": "x"},
        )
        session.add_all([device, interface, run])
        session.flush()
        sample = TrafficSample(
            timestamp=T0,
            measurement_scope="interface",
            device_id=None,
            interface_id=interface.id,
            source="snmp",
            direction="in",
            bytes=1234,
            reliability="exact",
            confidence=None,
            coverage="unknown",
            attribution_basis=None,
            adapter="snmp-if-mib",
            metadata_json={"delta_status": "normal"},
            ingest_key="b" * 64,
            collection_run_id=run.id,
        )
        session.add(sample)
        session.commit()
        sample_id = sample.id

    with SessionLocal() as session:
        loaded = session.get(TrafficSample, sample_id)
        assert loaded is not None
        assert loaded.timestamp == T0 and loaded.timestamp.tzinfo is timezone.utc
        assert loaded.metadata_json == {"delta_status": "normal"}
        assert loaded.bytes == 1234
        assert session.get(Device, 1).metadata_json == {"sources": ["arp_cache"]}


def test_scope_entity_and_reliability_constraints(migrated):
    engine, _url, _path = migrated
    SessionLocal = create_session_factory(engine)
    with SessionLocal() as session:
        session.add(_device())
        session.flush()
        # Device sample linked to interface is rejected.
        session.add(
            TrafficSample(
                timestamp=T0,
                measurement_scope="device",
                device_id="mac:a8:bb:cc:dd:ee:01",
                interface_id=1,
                source="ipfix",
                direction="upload",
                bytes=10,
                reliability="exact",
                coverage="unknown",
                ingest_key="c" * 64,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        # Interface sample with device_id is rejected.
        session.add(
            TrafficSample(
                timestamp=T0,
                measurement_scope="interface",
                device_id="mac:a8:bb:cc:dd:ee:01",
                interface_id=None,
                source="snmp",
                direction="in",
                bytes=10,
                reliability="exact",
                coverage="unknown",
                ingest_key="d" * 64,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        # Wrong direction family is rejected.
        session.add(
            TrafficSample(
                timestamp=T0,
                measurement_scope="device",
                device_id="mac:a8:bb:cc:dd:ee:01",
                interface_id=None,
                source="ipfix",
                direction="in",
                bytes=10,
                reliability="exact",
                coverage="unknown",
                ingest_key="e" * 64,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        # Invalid reliability is rejected.
        session.add(
            TrafficSample(
                timestamp=T0,
                measurement_scope="device",
                device_id="mac:a8:bb:cc:dd:ee:01",
                interface_id=None,
                source="ipfix",
                direction="upload",
                bytes=10,
                reliability="estimated",
                coverage="unknown",
                ingest_key="f" * 64,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_ip_history_allows_repeated_periods_and_unique_constraints_enforced(migrated):
    engine, _url, _path = migrated
    SessionLocal = create_session_factory(engine)
    with SessionLocal() as session:
        session.add(_device())
        session.flush()
        # Same device/IP/source can have multiple independent periods.
        for index in range(2):
            session.add(
                DeviceIpHistory(
                    device_id="mac:a8:bb:cc:dd:ee:01",
                    ip_address="192.168.1.10",
                    first_seen=T0,
                    last_seen=T0,
                    ended_at=None if index else T0,
                    source="arp_cache",
                    confidence="high",
                )
            )
        session.add(
            DeviceIpHistory(
                device_id="mac:a8:bb:cc:dd:ee:01",
                ip_address="192.168.1.11",
                first_seen=T0,
                last_seen=T0,
                source="arp_cache",
                confidence="high",
            )
        )
        session.commit()

        # Duplicate device_id/mac_address and interface agent/index are rejected.
        session.add(_device(device_id="mac:aa:bb:cc:dd:ee:02"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        session.add_all(
            [
                Interface(
                    agent_key="192.0.2.1:161",
                    interface_index=1,
                    first_seen=T0,
                    last_seen=T0,
                ),
                Interface(
                    agent_key="192.0.2.1:161",
                    interface_index=1,
                    first_seen=T0,
                    last_seen=T0,
                ),
            ]
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        # Different agent may reuse the same ifIndex.
        session.add_all(
            [
                Interface(
                    agent_key="192.0.2.1:161",
                    interface_index=1,
                    first_seen=T0,
                    last_seen=T0,
                ),
                Interface(
                    agent_key="192.0.2.2:161",
                    interface_index=1,
                    first_seen=T0,
                    last_seen=T0,
                ),
            ]
        )
        session.commit()

        session.add(
            AdapterStatus(
                adapter_name="ipfix-flow-receiver",
                source="ipfix",
                enabled=False,
                configured=False,
                healthy=False,
                capabilities={},
                config={},
            )
        )
        session.add(
            AdapterStatus(
                adapter_name="ipfix-flow-receiver",
                source="ipfix",
                enabled=False,
                configured=False,
                healthy=False,
                capabilities={},
                config={},
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()


def test_naive_datetime_is_rejected(migrated):
    engine, _url, _path = migrated
    SessionLocal = create_session_factory(engine)
    with SessionLocal() as session:
        session.add(_device(first_seen=datetime(2026, 1, 1, 12, 0, 0)))
        with pytest.raises((ValueError, StatementError)):
            session.commit()
        session.rollback()


def test_utc_datetime_type_roundtrip():
    value = datetime(2026, 1, 1, 15, 30, tzinfo=timezone.utc)
    assert UTCDateTime().process_bind_param(value, None) == value
    with pytest.raises(ValueError):
        UTCDateTime().process_bind_param(datetime(2026, 1, 1, 15, 30), None)
    assert UTCDateTime().process_result_value(datetime(2026, 1, 1, 15, 30), None) == value

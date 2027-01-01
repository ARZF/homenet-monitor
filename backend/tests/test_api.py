"""Stage 3 FastAPI REST API tests: synthetic DB/data, no network or real exporter."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.adapters.per_device_traffic import AdapterHealth
from app.api.app import create_app
from app.core.device_traffic import TrafficDirection, TrafficReliability
from app.db import create_db_engine, create_session_factory
from app.services.persistence import PersistenceService
from tests.test_persistence import (
    DEVICE_A,
    DEVICE_B,
    MAC_A,
    MAC_B,
    T0,
    T1,
    T2,
    _device_sample,
    _iface_snapshot,
    _interface,
    _ipfix_summary,
    _normal_delta,
    _obs,
    _result,
    _snapshot,
)

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"


@pytest.fixture(autouse=True)
def _clean_ipfix_env(monkeypatch):
    """Isolate live IPFIX status from the developer's shell environment."""
    import os

    for key in list(os.environ):
        if key.startswith(("HOMENET_IPFIX_", "HOMENET_INVENTORY_")):
            monkeypatch.delenv(key, raising=False)


def _alembic_config(url: str) -> Config:
    config = Config(str(ALEMBIC_INI))
    config.set_main_option("sqlalchemy.url", url)
    return config


@pytest.fixture
def api(tmp_path):
    db_path = tmp_path / "api.db"
    url = f"sqlite:///{db_path.as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    SessionLocal = create_session_factory(engine)
    persistence = PersistenceService(SessionLocal)
    clock = {"now": T2}
    app = create_app(
        engine=engine,
        session_factory=SessionLocal,
        clock=lambda: clock["now"],
        poll_enabled=False,
    )
    with TestClient(app) as client:
        yield client, persistence, SessionLocal, engine, clock
    engine.dispose()


def _seed_standard(persistence: PersistenceService):
    snapshot0 = _snapshot(_obs("192.168.1.10"), interfaces=[_interface(observed_at=T0)], collected_at=T0)
    result0 = _result(
        collected_at=T0,
        interfaces=[_iface_snapshot(1, _normal_delta(in_bytes=1000, out_bytes=2000, current=T0))],
        ipfix=_ipfix_summary(
            [
                _device_sample(
                    direction=TrafficDirection.UPLOAD,
                    reliability=TrafficReliability.EXACT,
                    bytes_=500,
                    timestamp=T0,
                ),
                _device_sample(
                    direction=TrafficDirection.DOWNLOAD,
                    reliability=TrafficReliability.EXACT,
                    bytes_=400,
                    timestamp=T0,
                ),
            ]
        ),
    )
    first = persistence.save_collector_result(result0, snapshot0, trigger="poll")

    snapshot1 = _snapshot(
        _obs("192.168.1.11", observed_at=T1),
        _obs("192.168.1.20", MAC_B, hostname="phone", observed_at=T1),
        interfaces=[_interface(observed_at=T1)],
        collected_at=T1,
    )
    result1 = _result(
        collected_at=T1,
        interfaces=[_iface_snapshot(1, _normal_delta(in_bytes=300, out_bytes=400, current=T1))],
        ipfix=_ipfix_summary(
            [
                _device_sample(
                    direction=TrafficDirection.UPLOAD,
                    reliability=TrafficReliability.SAMPLED,
                    bytes_=700,
                    timestamp=T1,
                ),
                _device_sample(
                    direction=TrafficDirection.UPLOAD,
                    reliability=TrafficReliability.UNKNOWN,
                    bytes_=900,
                    timestamp=T1,
                ),
            ],
            status="traffic_observed_mixed_reliability",
            reliability_modes=[TrafficReliability.SAMPLED, TrafficReliability.UNKNOWN],
        ),
    )
    second = persistence.save_collector_result(result1, snapshot1, trigger="poll")
    return first, second


def test_status_endpoint_reports_database_polling_last_run_and_adapters(api):
    client, persistence, _SessionLocal, _engine, _clock = api
    _seed_standard(persistence)

    response = client.get("/api/v1/status")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["database"]["status"] == "ok"
    assert "test_api" in payload["database"]["path"] or "api.db" in payload["database"]["path"]
    assert payload["polling"] == {
        "enabled": False,
        "running": False,
        "interval_seconds": 60.0,
        "last_attempt_at": None,
        "last_success_at": None,
        "last_error": None,
    }
    assert payload["last_collection_run"]["status"] == "success"
    assert payload["last_collection_run"]["complete"] is True
    assert payload["last_collection_run"]["snmp_status"] == "ok"
    assert payload["last_collection_run"]["ipfix_status"] == "traffic_observed_mixed_reliability"
    assert [item["adapter_name"] for item in payload["adapters"]] == [
        "ipfix-flow-receiver",
        "snmp-if-mib",
    ]
    assert payload["last_persistence_error"] is None


def test_devices_list_filters_pagination_and_detail_history(api):
    client, persistence, _SessionLocal, _engine, _clock = api
    _seed_standard(persistence)

    listing = client.get("/api/v1/devices")
    assert listing.status_code == 200
    payload = listing.json()
    assert payload["total"] == 2
    assert payload["limit"] == 50 and payload["offset"] == 0
    by_id = {item["device_id"]: item for item in payload["items"]}
    assert set(by_id) == {DEVICE_A, DEVICE_B}
    assert by_id[DEVICE_A]["current_ip_addresses"] == ["192.168.1.11"]
    assert by_id[DEVICE_A]["metadata"]["ambiguous"] is False
    assert by_id[DEVICE_A]["identity_confidence"] == "high"
    assert by_id[DEVICE_B]["current_ip_addresses"] == ["192.168.1.20"]

    by_ip = client.get("/api/v1/devices", params={"ip_address": "192.168.1.11"})
    assert [item["device_id"] for item in by_ip.json()["items"]] == [DEVICE_A]
    by_mac = client.get("/api/v1/devices", params={"mac_address": MAC_B})
    assert [item["device_id"] for item in by_mac.json()["items"]] == [DEVICE_B]
    by_host = client.get("/api/v1/devices", params={"hostname": "phon"})
    assert [item["device_id"] for item in by_host.json()["items"]] == [DEVICE_B]

    page = client.get("/api/v1/devices", params={"limit": 1, "offset": 1})
    assert page.status_code == 200
    assert page.json()["total"] == 2 and len(page.json()["items"]) == 1
    assert page.json()["limit"] == 1 and page.json()["offset"] == 1
    assert client.get("/api/v1/devices", params={"limit": 0}).status_code == 422
    assert client.get("/api/v1/devices", params={"limit": 501}).status_code == 422
    assert client.get("/api/v1/devices", params={"offset": -1}).status_code == 422

    detail = client.get(f"/api/v1/devices/{DEVICE_A}")
    assert detail.status_code == 200
    device = detail.json()
    assert device["device_id"] == DEVICE_A and device["mac_address"] == MAC_A
    assert device["current_ip_addresses"] == ["192.168.1.11"]
    history = device["ip_history"]
    assert [(item["ip_address"], item["ended_at"] is None) for item in history] == [
        ("192.168.1.10", False),
        ("192.168.1.11", True),
    ]
    assert all(item["device_id"] == DEVICE_A for item in history)
    # Timestamps in API are timezone-aware.
    parsed = datetime.fromisoformat(history[0]["first_seen"].replace("Z", "+00:00"))
    assert parsed.tzinfo is not None

    missing = client.get("/api/v1/devices/mac:00:00:00:00:00:99")
    assert missing.status_code == 404
    assert missing.json()["detail"] == "device not found"


def test_interfaces_list_filters_pagination_and_detail(api):
    client, persistence, _SessionLocal, _engine, _clock = api
    _seed_standard(persistence)

    listing = client.get("/api/v1/interfaces")
    assert listing.status_code == 200
    payload = listing.json()
    assert payload["total"] == 1
    interface = payload["items"][0]
    assert interface["agent_key"] == "198.51.100.7:161"
    assert interface["interface_index"] == 1
    assert interface["name"] == "eth0" and interface["description"] == "LAN"
    assert interface["last_seen"].startswith("2026-01-01T12:05:00")
    interface_id = interface["id"]

    filtered = client.get(
        "/api/v1/interfaces",
        params={"agent_key": "198.51.100.7:161", "interface_index": 1},
    )
    assert filtered.json()["total"] == 1
    empty = client.get("/api/v1/interfaces", params={"agent_key": "192.0.2.99:161"})
    assert empty.json()["total"] == 0 and empty.json()["items"] == []
    page = client.get("/api/v1/interfaces", params={"limit": 1, "offset": 0})
    assert len(page.json()["items"]) == 1

    detail = client.get(f"/api/v1/interfaces/{interface_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == interface_id
    assert client.get("/api/v1/interfaces/999999").status_code == 404


def test_traffic_history_filters_pagination_and_time_validation(api):
    client, persistence, _SessionLocal, _engine, _clock = api
    _seed_standard(persistence)

    all_rows = client.get(
        "/api/v1/traffic/history",
        params={"from": "2026-01-01T11:00:00Z", "to": "2026-01-01T13:00:00Z"},
    )
    assert all_rows.status_code == 200
    payload = all_rows.json()
    assert payload["total"] == 8  # run0: 2 interface + 2 device; run1: 2 interface + 2 device
    assert payload["limit"] == 50 and payload["offset"] == 0
    timestamps = [row["timestamp"] for row in payload["items"]]
    assert timestamps == sorted(timestamps)
    parsed = [datetime.fromisoformat(ts.replace("Z", "+00:00")) for ts in timestamps]
    assert all(ts.tzinfo is not None for ts in parsed)
    assert all(row["coverage"] == "unknown" for row in payload["items"])

    interface_rows = client.get(
        "/api/v1/traffic/history",
        params={"measurement_scope": "interface", "from": "2026-01-01T11:00:00Z", "to": "2026-01-01T13:00:00Z"},
    ).json()
    assert interface_rows["total"] == 4
    assert all(row["measurement_scope"] == "interface" for row in interface_rows["items"])
    assert all(row["device_id"] is None and row["source"] == "snmp" for row in interface_rows["items"])
    assert {(row["direction"], row["bytes"]) for row in interface_rows["items"]} == {
        ("in", 1000),
        ("out", 2000),
        ("in", 300),
        ("out", 400),
    }

    device_rows = client.get(
        "/api/v1/traffic/history",
        params={"measurement_scope": "device", "device_id": DEVICE_A},
    ).json()
    assert device_rows["total"] == 4
    assert all(row["interface_id"] is None and row["source"] == "ipfix" for row in device_rows["items"])
    assert all(row["confidence"] == "medium" and row["coverage"] == "unknown" for row in device_rows["items"])
    assert all(row["attribution_basis"] == "pre_nat_lan_flow" for row in device_rows["items"])

    sampled = client.get("/api/v1/traffic/history", params={"reliability": "sampled"}).json()
    assert sampled["total"] == 1
    assert sampled["items"][0]["bytes"] == 700 and sampled["items"][0]["reliability"] == "sampled"
    unknown = client.get("/api/v1/traffic/history", params={"reliability": "unknown"}).json()
    assert unknown["total"] == 1 and unknown["items"][0]["bytes"] == 900
    exact = client.get("/api/v1/traffic/history", params={"reliability": "exact"}).json()
    assert exact["total"] == 6

    by_interface_id = client.get(
        "/api/v1/traffic/history", params={"interface_id": interface_rows["items"][0]["interface_id"]}
    ).json()
    assert by_interface_id["total"] == 4
    by_source = client.get("/api/v1/traffic/history", params={"source": "snmp", "direction": "in"}).json()
    assert by_source["total"] == 2
    by_direction = client.get("/api/v1/traffic/history", params={"direction": "download"}).json()
    assert by_direction["total"] == 1

    # Time range is inclusive and explicit.
    narrow = client.get(
        "/api/v1/traffic/history",
        params={"from": "2026-01-01T12:00:00Z", "to": "2026-01-01T12:00:00Z"},
    ).json()
    assert narrow["total"] == 4  # only run0 samples at exactly T0
    future = client.get(
        "/api/v1/traffic/history",
        params={"from": "2026-01-02T00:00:00Z", "to": "2026-01-03T00:00:00Z"},
    ).json()
    assert future["total"] == 0

    # Pagination.
    page = client.get("/api/v1/traffic/history", params={"limit": 2, "offset": 2}).json()
    assert len(page["items"]) == 2 and page["total"] == 8 and page["offset"] == 2

    # Default range is the last 24h UTC (clock = T2 = T0 + 10 min).
    default = client.get("/api/v1/traffic/history").json()
    assert default["total"] == 8

    # Naive input, reversed range and invalid enum values are rejected with 422.
    assert client.get("/api/v1/traffic/history", params={"from": "2026-01-01T12:00:00"}).status_code == 422
    assert client.get("/api/v1/traffic/history", params={"to": "2026-01-01T12:00:00"}).status_code == 422
    assert client.get(
        "/api/v1/traffic/history",
        params={"from": "2026-01-01T13:00:00Z", "to": "2026-01-01T12:00:00Z"},
    ).status_code == 422
    assert client.get("/api/v1/traffic/history", params={"measurement_scope": "site"}).status_code == 422
    assert client.get("/api/v1/traffic/history", params={"reliability": "estimated"}).status_code == 422
    assert client.get("/api/v1/traffic/history", params={"limit": 0}).status_code == 422
    assert client.get("/api/v1/traffic/history", params={"limit": 501}).status_code == 422


def test_traffic_summary_hour_and_day_separate_scope_and_reliability(api):
    client, persistence, _SessionLocal, _engine, _clock = api
    _seed_standard(persistence)
    params = {"from": "2026-01-01T11:00:00Z", "to": "2026-01-01T13:00:00Z"}

    hourly = client.get("/api/v1/traffic/summary", params={**params, "interval": "hour"})
    assert hourly.status_code == 200
    payload = hourly.json()
    assert payload["from"] == "2026-01-01T11:00:00Z"
    assert payload["to"] == "2026-01-01T13:00:00Z"
    assert payload["interval"] == "hour"
    buckets = {
        (
            bucket["measurement_scope"],
            bucket["device_id"],
            bucket["interface_id"],
            bucket["direction"],
            bucket["reliability"],
            bucket["bucket_start"],
        ): bucket["total_bytes"]
        for bucket in payload["buckets"]
    }
    bucket_start = "2026-01-01T12:00:00Z"
    assert buckets[("interface", None, 1, "in", "exact", bucket_start)] == 1300
    assert buckets[("interface", None, 1, "out", "exact", bucket_start)] == 2400
    assert buckets[("device", DEVICE_A, None, "upload", "exact", bucket_start)] == 500
    assert buckets[("device", DEVICE_A, None, "download", "exact", bucket_start)] == 400
    assert buckets[("device", DEVICE_A, None, "upload", "sampled", bucket_start)] == 700
    assert buckets[("device", DEVICE_A, None, "upload", "unknown", bucket_start)] == 900
    assert len(buckets) == 6
    # A device scope bucket cannot contain interface bytes and vice versa.
    assert all(
        (bucket["device_id"] is None) == (bucket["measurement_scope"] == "interface")
        for bucket in payload["buckets"]
    )

    filtered = client.get(
        "/api/v1/traffic/summary",
        params={**params, "interval": "hour", "reliability": "sampled"},
    ).json()
    assert len(filtered["buckets"]) == 1
    assert filtered["buckets"][0]["reliability"] == "sampled"
    assert filtered["buckets"][0]["total_bytes"] == 700

    device_only = client.get(
        "/api/v1/traffic/summary",
        params={**params, "interval": "hour", "measurement_scope": "device"},
    ).json()
    assert all(bucket["measurement_scope"] == "device" for bucket in device_only["buckets"])
    assert sum(bucket["total_bytes"] for bucket in device_only["buckets"]) == 2500

    daily = client.get("/api/v1/traffic/summary", params={**params, "interval": "day"})
    assert daily.status_code == 200
    day_payload = daily.json()
    assert day_payload["interval"] == "day"
    assert {bucket["bucket_start"] for bucket in day_payload["buckets"]} == {
        "2026-01-01T00:00:00Z"
    }
    assert {bucket["bucket_end"] for bucket in day_payload["buckets"]} == {
        "2026-01-02T00:00:00Z"
    }
    day_totals = {
        (b["measurement_scope"], b["device_id"], b["direction"], b["reliability"]): b["total_bytes"]
        for b in day_payload["buckets"]
    }
    assert day_totals == {
        ("interface", None, "in", "exact"): 1300,
        ("interface", None, "out", "exact"): 2400,
        ("device", DEVICE_A, "upload", "exact"): 500,
        ("device", DEVICE_A, "download", "exact"): 400,
        ("device", DEVICE_A, "upload", "sampled"): 700,
        ("device", DEVICE_A, "upload", "unknown"): 900,
    }

    # Partial day range is respected (does not blindly return whole-day totals).
    partial = client.get(
        "/api/v1/traffic/summary",
        params={"from": "2026-01-01T12:00:00Z", "to": "2026-01-01T12:00:00Z", "interval": "day"},
    ).json()
    partial_totals = {
        (b["measurement_scope"], b["device_id"], b["direction"], b["reliability"]): b["total_bytes"]
        for b in partial["buckets"]
    }
    assert partial_totals[("interface", None, "in", "exact")] == 1000
    assert partial_totals[("device", DEVICE_A, "upload", "exact")] == 500
    assert ("device", DEVICE_A, "upload", "sampled") not in partial_totals

    assert client.get(
        "/api/v1/traffic/summary", params={**params, "interval": "minute"}
    ).status_code == 422
    assert client.get(
        "/api/v1/traffic/summary", params={"from": "2026-01-01T12:00:00"}
    ).status_code == 422


def test_adapters_endpoint_and_live_ipfix_status_never_report_persisted_status_as_live(api):
    client, persistence, _SessionLocal, _engine, _clock = api
    _seed_standard(persistence)

    adapters = client.get("/api/v1/adapters")
    assert adapters.status_code == 200
    rows = {row["adapter_name"]: row for row in adapters.json()}
    assert set(rows) == {"snmp-if-mib", "ipfix-flow-receiver"}
    assert rows["snmp-if-mib"]["enabled"] is True
    assert rows["snmp-if-mib"]["config"] == {"host": "198.51.100.7", "port": 161, "version": "2c"}
    # /adapters lists persisted rows, explicitly marked as persisted (historical) data.
    assert rows["ipfix-flow-receiver"]["status"] == "traffic_observed_mixed_reliability"
    assert rows["ipfix-flow-receiver"]["status_source"] == "persisted"
    assert rows["ipfix-flow-receiver"]["capabilities"]["per_device_traffic"] is True
    assert rows["ipfix-flow-receiver"]["config"]["bind_port"] == 4739

    # The live IPFIX endpoint never presents persisted data as the current runtime state:
    # this app runs with polling disabled and IPFIX disabled in the current configuration.
    status = client.get("/api/v1/adapters/ipfix/status")
    assert status.status_code == 200
    payload = status.json()
    assert payload["enabled"] is False and payload["configured"] is False and payload["healthy"] is False
    assert payload["status"] == "disabled"
    assert payload["config_state"] == "disabled"
    assert payload["runtime_state"] == "disabled"
    assert payload["traffic_observed"] is False
    assert payload["capabilities"]["per_device_traffic"] is False
    assert payload["diagnostics"] == []
    assert "not proof that no devices exist" in payload["inventory"]["attribution_limitation"]
    assert payload["last_error"] is None
    # The seeded run is exposed only as history, clearly labelled.
    assert payload["last_persisted"]["status"] == "traffic_observed_mixed_reliability"
    assert payload["last_persisted"]["healthy"] is True
    assert payload["last_persisted"]["last_checked_at"] is not None
    assert payload["last_persisted"]["collection_run_id"] is not None

    # Exact state persisted later is still history, not the live status.
    persistence.save_collector_result(
        _result(
            collected_at=T2,
            ipfix=_ipfix_summary([_device_sample(timestamp=T2)]),
        ),
        _snapshot(_obs("192.168.1.10", observed_at=T2), collected_at=T2),
    )
    exact = client.get("/api/v1/adapters/ipfix/status").json()
    assert exact["status"] == "disabled"
    assert exact["last_persisted"]["status"] == "traffic_observed_exact"

    # Healthy receiver, no attributable traffic (persisted).
    no_traffic = _ipfix_summary(
        [],
        status="receiver_healthy_no_attributable_traffic",
        health_detail="receiver healthy",
    )
    persistence.save_collector_result(
        _result(collected_at=T2 + timedelta(minutes=1), ipfix=no_traffic),
        _snapshot(collected_at=T2 + timedelta(minutes=1)),
    )
    no_traffic_payload = client.get("/api/v1/adapters/ipfix/status").json()
    assert no_traffic_payload["status"] == "disabled"
    assert no_traffic_payload["healthy"] is False
    assert no_traffic_payload["last_persisted"]["status"] == "receiver_healthy_no_attributable_traffic"

    # Receiver unavailable (persisted) keeps its error as history only.
    unavailable = _ipfix_summary(
        [],
        status="receiver_unavailable",
        healthy=False,
        health_detail="cannot bind UDP receiver: port in use",
    )
    persistence.save_collector_result(
        _result(collected_at=T2 + timedelta(minutes=2), ipfix=unavailable),
        _snapshot(collected_at=T2 + timedelta(minutes=2)),
    )
    unavailable_payload = client.get("/api/v1/adapters/ipfix/status").json()
    assert unavailable_payload["status"] == "disabled"
    assert unavailable_payload["healthy"] is False
    assert unavailable_payload["last_error"] is None  # live error, not the persisted one
    assert "port in use" in unavailable_payload["last_persisted"]["last_error"]

    # IPFIX disabled after being enabled: explicit disabled live state.
    disabled_result = _result(collected_at=T2 + timedelta(minutes=3), ipfix=None)
    persistence.save_collector_result(
        disabled_result, _snapshot(collected_at=T2 + timedelta(minutes=3))
    )
    disabled = client.get("/api/v1/adapters/ipfix/status").json()
    assert disabled["enabled"] is False
    assert disabled["configured"] is False
    assert disabled["healthy"] is False
    assert disabled["status"] == "disabled"
    assert disabled["capabilities"]["per_device_traffic"] is False
    assert "not proof that no devices exist" in disabled["inventory"]["attribution_limitation"]
    assert disabled["last_persisted"]["status"] == "disabled"
    # No secret in adapter/status payloads.
    blob = client.get("/api/v1/adapters").text + status.text
    assert "community" not in blob.lower()
    assert "never-leak-this" not in blob


def test_fresh_database_without_runs_reports_ipfix_disabled(tmp_path):
    url = f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    try:
        app = create_app(engine=engine, poll_enabled=False)
        with TestClient(app) as client:
            status = client.get("/api/v1/adapters/ipfix/status").json()
            assert status["enabled"] is False
            assert status["status"] == "disabled"
            assert status["capabilities"]["per_device_traffic"] is False
            assert "not proof that no devices exist" in status["inventory"]["attribution_limitation"]
            assert client.get("/api/v1/adapters").json() == []
    finally:
        engine.dispose()


def test_database_unavailable_returns_503_and_status_reports_error_without_secrets(tmp_path):
    # Valid SQLite file but no migrated tables: queries fail like an unavailable DB.
    url = f"sqlite:///{(tmp_path / 'empty.db').as_posix()}"
    engine = create_db_engine(url)
    try:
        app = create_app(engine=engine, poll_enabled=False)
        with TestClient(app) as client:
            for path in (
                "/api/v1/devices",
                "/api/v1/interfaces",
                "/api/v1/traffic/history",
                "/api/v1/traffic/summary",
                "/api/v1/adapters",
                "/api/v1/adapters/ipfix/status",
            ):
                response = client.get(path)
                assert response.status_code == 503, path
                assert response.json() == {"detail": "database unavailable"}
                assert "sqlite" not in response.text.lower()

            status = client.get("/api/v1/status")
            assert status.status_code == 200
            payload = status.json()
            assert payload["status"] == "degraded"
            assert payload["database"]["status"] == "error"
            assert "OperationalError" in payload["database"]["detail"]
            assert payload["last_collection_run"] is None
            assert payload["adapters"] == []
            assert "sqlite" not in status.text.lower()
    finally:
        engine.dispose()


def test_import_and_create_app_do_not_create_database_file(tmp_path):
    db_path = tmp_path / "not-yet-created.db"
    app = create_app(database_url=f"sqlite:///{db_path.as_posix()}", poll_enabled=False)
    assert app is not None
    assert not db_path.exists()  # no DB connection until lifespan/request


def test_ipfix_status_endpoint_separates_persisted_diagnostics_from_live_state(api):
    from app.schemas.collector import IpfixDiagnosticView

    client, persistence, _SessionLocal, _engine, _clock = api
    snapshot = _snapshot(_obs("192.168.1.10"), collected_at=T0)
    summary = _ipfix_summary(
        [], status="receiver_healthy_no_attributable_traffic"
    ).model_copy(
        update={
            "diagnostics": [
                IpfixDiagnosticView(
                    code="exporter_not_allowed",
                    detail="datagram from exporter 192.0.2.99:4739 rejected: source address is not in HOMENET_IPFIX_ALLOWED_EXPORTERS",
                )
            ],
        }
    )
    persistence.save_collector_result(_result(collected_at=T0, ipfix=summary), snapshot)
    payload = client.get("/api/v1/adapters/ipfix/status").json()
    # No receiver runs in this process, so there are no live diagnostics.
    assert payload["status"] == "disabled"
    assert payload["diagnostics"] == []
    # Persisted diagnostics remain available as explicitly historical data only.
    persisted = payload["last_persisted"]
    assert persisted["status"] == "receiver_healthy_no_attributable_traffic"
    assert len(persisted["diagnostics"]) == 1
    assert persisted["diagnostics"][0]["code"] == "exporter_not_allowed"
    assert "HOMENET_IPFIX_ALLOWED_EXPORTERS" in persisted["diagnostics"][0]["detail"]

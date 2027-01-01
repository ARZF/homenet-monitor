"""Frontend/backend API contract tests.

Compares frontend/src/api/types.ts against the real FastAPI OpenAPI schema and verifies
real response key sets and error shapes so the TypeScript mirror cannot drift silently.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.api.app import create_app
from app.db import create_db_engine, create_session_factory
from app.services.persistence import PersistenceService
from tests.test_api import _seed_standard
from tests.test_persistence import T2

BACKEND_DIR = Path(__file__).resolve().parents[1]
TYPES_TS = BACKEND_DIR.parent / "frontend" / "src" / "api" / "types.ts"
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"

INTERFACE_MAP = {
    "DatabaseStatus": "DatabaseStatus",
    "PollingStatus": "PollingStatus",
    "CollectionRunRead": "CollectionRunRead",
    "AdapterStatusRead": "AdapterStatusRead",
    "StatusResponse": "StatusResponse",
    "DeviceRead": "DeviceRead",
    "DeviceIpHistoryRead": "DeviceIpHistoryRead",
    "DeviceDetail": "DeviceDetail",
    "InterfaceRead": "InterfaceRead",
    "TrafficSampleRead": "TrafficSampleRead",
    "TrafficSummaryBucket": "TrafficSummaryBucket",
    "TrafficSummaryResponse": "TrafficSummaryResponse",
    "IpfixConfigView": "IpfixConfigView",
    "PerDeviceTrafficCapabilities": "PerDeviceTrafficCapabilities",
    "IpfixDiagnosticView": "IpfixDiagnosticView",
    "IpfixInventorySummary": "IpfixInventorySummary",
    "IpfixPersistedStatus": "IpfixPersistedStatus",
    "IpfixAdapterStatusResponse": "IpfixAdapterStatusResponse",
}

ENUM_FIELDS = {
    "MeasurementScope": ("TrafficSampleRead", "measurement_scope"),
    "SourceValue": ("TrafficSampleRead", "source"),
    "ReliabilityValue": ("TrafficSampleRead", "reliability"),
    "DirectionValue": ("TrafficSampleRead", "direction"),
    "DeviceTrafficSourceValue": ("PerDeviceTrafficCapabilities", "supported_sources"),
    "DeviceIdentityBasisValue": ("PerDeviceTrafficCapabilities", "identity_basis"),
}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for key in list(os.environ):
        if key.startswith(("HOMENET_IPFIX_", "HOMENET_INVENTORY_")):
            monkeypatch.delenv(key, raising=False)


def _alembic_config(url: str) -> Config:
    config = Config(str(ALEMBIC_INI))
    config.set_main_option("sqlalchemy.url", url)
    return config


def _load_ts_interfaces() -> dict[str, dict[str, tuple[str, bool]]]:
    text = TYPES_TS.read_text(encoding="utf-8")
    raw: dict[str, tuple[str | None, dict[str, tuple[str, bool]]]] = {}
    for match in re.finditer(r"export interface (\w+)(?: extends (\w+))? \{([^}]*)\}", text, re.S):
        name, base, body = match.group(1), match.group(2), match.group(3)
        fields: dict[str, tuple[str, bool]] = {}
        for line in body.splitlines():
            field = re.match(r"\s*([A-Za-z_]\w*)(\?)?:\s*(.+?);\s*$", line)
            if field:
                fields[field.group(1)] = (field.group(3), bool(field.group(2)))
        raw[name] = (base, fields)

    resolved: dict[str, dict[str, tuple[str, bool]]] = {}

    def resolve(name: str) -> dict[str, tuple[str, bool]]:
        if name in resolved:
            return resolved[name]
        base, fields = raw[name]
        merged = dict(resolve(base)) if base else {}
        merged.update(fields)
        resolved[name] = merged
        return merged

    for name in raw:
        resolve(name)
    return resolved


def _load_ts_unions() -> dict[str, set[str]]:
    text = TYPES_TS.read_text(encoding="utf-8")
    unions: dict[str, set[str]] = {}
    for match in re.finditer(r"export type (\w+)\s*=\s*([^;]+);", text, re.S):
        values = re.findall(r'"([^"]+)"', match.group(2))
        if values:
            unions[match.group(1)] = set(values)
    return unions


def _nullable(prop: dict) -> bool:
    if "anyOf" in prop:
        return any(item.get("type") == "null" for item in prop["anyOf"])
    kind = prop.get("type")
    if isinstance(kind, list):
        return "null" in kind
    return bool(prop.get("nullable", False))


def _schema_enum(prop: dict, components: dict) -> set[str]:
    if "$ref" in prop:
        name = prop["$ref"].split("/")[-1]
        return set(components[name].get("enum", []))
    if "enum" in prop:
        return set(prop["enum"])
    if prop.get("type") == "array":
        return _schema_enum(prop.get("items", {}), components)
    values: set[str] = set()
    for item in prop.get("anyOf", []):
        values |= _schema_enum(item, components)
    return values


def test_frontend_types_match_openapi_schemas():
    app = create_app(database_url="sqlite:///:memory:", poll_enabled=False)
    components = app.openapi()["components"]["schemas"]
    interfaces = _load_ts_interfaces()

    problems: list[str] = []
    for ts_name, schema_name in INTERFACE_MAP.items():
        fields = interfaces.get(ts_name)
        if fields is None:
            problems.append(f"missing TS interface {ts_name}")
            continue
        schema = components[schema_name]
        props = schema.get("properties", {})
        only_ts = sorted(set(fields) - set(props))
        only_api = sorted(set(props) - set(fields))
        if only_ts or only_api:
            problems.append(f"{ts_name}: only-in-TS={only_ts} only-in-API={only_api}")
        required = set(schema.get("required", []))
        for field_name, (ts_type, optional) in fields.items():
            if field_name not in props:
                continue
            ts_nullable = "null" in ts_type
            api_nullable = _nullable(props[field_name])
            if ts_nullable != api_nullable:
                problems.append(
                    f"{ts_name}.{field_name}: TS nullable={ts_nullable} API nullable={api_nullable}"
                )
            if optional and field_name in required:
                problems.append(f"{ts_name}.{field_name}: optional in TS but required by API")

    unions = _load_ts_unions()
    for ts_union, (schema_name, field_name) in ENUM_FIELDS.items():
        prop = components[schema_name]["properties"][field_name]
        api_values = _schema_enum(prop, components)
        ts_values = unions.get(ts_union, set())
        if api_values != ts_values:
            problems.append(f"{ts_union}: TS={sorted(ts_values)} API={sorted(api_values)}")

    assert not problems, "\n".join(problems)


@pytest.fixture
def contract_client(tmp_path):
    db_path = tmp_path / "contract.db"
    url = f"sqlite:///{db_path.as_posix()}"
    command.upgrade(_alembic_config(url), "head")
    engine = create_db_engine(url)
    SessionLocal = create_session_factory(engine)
    persistence = PersistenceService(SessionLocal)
    app = create_app(engine=engine, session_factory=SessionLocal, clock=lambda: T2, poll_enabled=False)
    with TestClient(app) as client:
        _seed_standard(persistence)
        yield client
    engine.dispose()


def _props(components: dict, schema_name: str) -> set[str]:
    return set(components[schema_name]["properties"])


def test_real_responses_match_typescript_field_sets(contract_client):
    components = create_app(database_url="sqlite:///:memory:", poll_enabled=False).openapi()["components"]["schemas"]

    status = contract_client.get("/api/v1/status")
    assert status.status_code == 200
    body = status.json()
    assert set(body) == _props(components, "StatusResponse")
    assert set(body["database"]) == _props(components, "DatabaseStatus")
    assert set(body["polling"]) == _props(components, "PollingStatus")
    assert body["last_collection_run"] is not None
    assert set(body["last_collection_run"]) == _props(components, "CollectionRunRead")
    assert body["adapters"]
    assert set(body["adapters"][0]) == _props(components, "AdapterStatusRead")

    devices = contract_client.get("/api/v1/devices")
    assert devices.status_code == 200
    page = devices.json()
    assert set(page) == {"items", "total", "limit", "offset"}
    assert page["total"] >= 1
    assert set(page["items"][0]) == _props(components, "DeviceRead")
    device_id = page["items"][0]["device_id"]

    detail = contract_client.get(f"/api/v1/devices/{device_id}")
    assert detail.status_code == 200
    detail_body = detail.json()
    assert set(detail_body) == _props(components, "DeviceDetail")
    assert detail_body["ip_history"]
    assert set(detail_body["ip_history"][0]) == _props(components, "DeviceIpHistoryRead")

    interfaces = contract_client.get("/api/v1/interfaces")
    assert interfaces.status_code == 200
    interface_page = interfaces.json()
    assert interface_page["total"] >= 1
    assert set(interface_page["items"][0]) == _props(components, "InterfaceRead")
    interface_id = interface_page["items"][0]["id"]

    interface = contract_client.get(f"/api/v1/interfaces/{interface_id}")
    assert interface.status_code == 200
    assert set(interface.json()) == _props(components, "InterfaceRead")

    history = contract_client.get("/api/v1/traffic/history", params={"from": "2000-01-01T00:00:00Z", "to": "2100-01-01T00:00:00Z"})
    assert history.status_code == 200
    history_page = history.json()
    assert set(history_page) == {"items", "total", "limit", "offset"}
    assert history_page["total"] >= 1
    assert set(history_page["items"][0]) == _props(components, "TrafficSampleRead")

    summary = contract_client.get("/api/v1/traffic/summary", params={"from": "2000-01-01T00:00:00Z", "to": "2100-01-01T00:00:00Z"})
    assert summary.status_code == 200
    summary_body = summary.json()
    assert set(summary_body) == _props(components, "TrafficSummaryResponse")
    assert "from" in summary_body and "from_" not in summary_body
    assert summary_body["buckets"]
    assert set(summary_body["buckets"][0]) == _props(components, "TrafficSummaryBucket")

    adapters = contract_client.get("/api/v1/adapters")
    assert adapters.status_code == 200
    assert adapters.json()
    assert set(adapters.json()[0]) == _props(components, "AdapterStatusRead")

    ipfix = contract_client.get("/api/v1/adapters/ipfix/status")
    assert ipfix.status_code == 200
    ipfix_body = ipfix.json()
    assert set(ipfix_body) == _props(components, "IpfixAdapterStatusResponse")
    assert set(ipfix_body["capabilities"]) == _props(components, "PerDeviceTrafficCapabilities")
    assert set(ipfix_body["config"]) == _props(components, "IpfixConfigView")
    assert set(ipfix_body["inventory"]) == _props(components, "IpfixInventorySummary")
    if ipfix_body["diagnostics"]:
        assert set(ipfix_body["diagnostics"][0]) == _props(components, "IpfixDiagnosticView")
    assert ipfix_body["last_persisted"] is not None
    assert set(ipfix_body["last_persisted"]) == _props(components, "IpfixPersistedStatus")


def test_error_response_shapes(contract_client):
    missing_device = contract_client.get("/api/v1/devices/does-not-exist")
    assert missing_device.status_code == 404
    assert missing_device.json() == {"detail": "device not found"}

    missing_interface = contract_client.get("/api/v1/interfaces/999999")
    assert missing_interface.status_code == 404
    assert missing_interface.json() == {"detail": "interface not found"}

    validation = contract_client.get("/api/v1/devices", params={"limit": 0})
    assert validation.status_code == 422
    detail = validation.json()["detail"]
    assert isinstance(detail, list) and detail
    assert {"loc", "msg", "type"} <= set(detail[0])
    assert "limit" in detail[0]["loc"]

    bad_range = contract_client.get(
        "/api/v1/traffic/summary",
        params={"from": "2026-01-02T00:00:00Z", "to": "2026-01-01T00:00:00Z"},
    )
    assert bad_range.status_code == 422
    assert isinstance(bad_range.json()["detail"], str)

    bad_scope = contract_client.get("/api/v1/traffic/history", params={"measurement_scope": "bogus"})
    assert bad_scope.status_code == 422
    assert isinstance(bad_scope.json()["detail"], list)


def test_database_unavailable_returns_degraded_status_and_503_details(tmp_path):
    db_path = tmp_path / "unmigrated.db"
    url = f"sqlite:///{db_path.as_posix()}"
    engine = create_db_engine(url)
    app = create_app(engine=engine, clock=lambda: T2, poll_enabled=False)
    try:
        with TestClient(app) as client:
            status = client.get("/api/v1/status")
            assert status.status_code == 200
            body = status.json()
            assert body["status"] == "degraded"
            assert body["database"]["status"] == "error"
            assert body["database"]["detail"].startswith("database unavailable")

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
                assert response.json() == {"detail": "database unavailable"}, path
    finally:
        engine.dispose()

"""Tests for SNMP health_check and response classification (mocked, no router)."""

from __future__ import annotations

import pytest
from pysnmp.error import PySnmpError
from pysnmp.hlapi.v3arch.asyncio import (
    ObjectIdentity,
    ObjectType,
    OctetString,
    SnmpEngine,
)
from pysnmp.proto import errind
from pysnmp.proto.rfc1905 import NoSuchInstance, NoSuchObject
from pysnmp.smi.view import MibViewController

from app.adapters.snmp import client
from app.adapters.snmp.client import SYS_DESCR_OID, HealthCheckResult, _RawResponse, health_check
from app.adapters.snmp.errors import (
    HealthStatus,
    SnmpAuthenticationError,
    SnmpNetworkError,
    SnmpProtocolError,
    SnmpTimeoutError,
    SnmpUnsupportedVersionError,
)
from app.core.config import SnmpSettings

# --- helpers ---------------------------------------------------------------


@pytest.fixture(scope="module")
def make_varbind():
    """Build MIB-resolved ObjectType varbinds like pysnmp returns from a real agent."""
    engine = SnmpEngine()
    mib_view = MibViewController(engine.get_mib_builder())

    def _make(value):
        varbind = ObjectType(ObjectIdentity(SYS_DESCR_OID), value)
        varbind.resolve_with_mib(mib_view)
        return varbind

    yield _make
    engine.close_dispatcher()


def _settings(**overrides) -> SnmpSettings:
    values = {
        "host": "192.168.1.1",
        "port": 161,
        "version": "2c",
        "community": "s3cret-community",
        "timeout": 1.0,
        "retries": 1,
    }
    values.update(overrides)
    return SnmpSettings(_env_file=None, **values)


def _raw(error_indication=None, error_status=0, error_index=0, var_binds=()) -> _RawResponse:
    return _RawResponse(
        error_indication=error_indication,
        error_status=error_status,
        error_index=error_index,
        var_binds=tuple(var_binds),
    )


def _patch_raw(monkeypatch, raw: _RawResponse) -> None:
    async def fake_raw_get(settings, oid):
        return raw

    monkeypatch.setattr(client, "_raw_get", fake_raw_get)


class _FakeEngine:
    def __init__(self):
        self.closed = False

    def close_dispatcher(self):
        self.closed = True


# --- health_check: success and each failure category -----------------------


async def test_health_check_ok(monkeypatch, make_varbind):
    _patch_raw(monkeypatch, _raw(var_binds=[make_varbind(OctetString("TP-Link TD-W9950"))]))

    result = await health_check(_settings())

    assert result == HealthCheckResult(
        status=HealthStatus.OK,
        host="192.168.1.1",
        port=161,
        version="2c",
        sys_descr="TP-Link TD-W9950",
        detail=None,
    )


async def test_health_check_timeout(monkeypatch):
    _patch_raw(monkeypatch, _raw(error_indication=errind.RequestTimedOut()))

    result = await health_check(_settings())

    assert result.status is HealthStatus.TIMEOUT
    assert result.sys_descr is None
    # Must stay honest about ambiguity for SNMPv1/v2c.
    assert "cannot distinguish" in result.detail
    assert "community" in result.detail


@pytest.mark.parametrize(
    "indication_name",
    ["UnknownCommunityName", "AuthenticationFailure", "AuthenticationError"],
)
async def test_health_check_authentication_failed_when_agent_says_so(monkeypatch, indication_name):
    _patch_raw(monkeypatch, _raw(error_indication=getattr(errind, indication_name)()))

    result = await health_check(_settings())

    assert result.status is HealthStatus.AUTHENTICATION_FAILED
    assert indication_name in result.detail


@pytest.mark.parametrize("indication_name", ["UnsupportedMsgProcessingModel", "UnsupportedSecurityModel"])
async def test_health_check_unsupported_version_from_agent(monkeypatch, indication_name):
    _patch_raw(monkeypatch, _raw(error_indication=getattr(errind, indication_name)()))

    result = await health_check(_settings())

    assert result.status is HealthStatus.UNSUPPORTED_VERSION
    assert indication_name in result.detail


async def test_health_check_unsupported_version_from_config_without_network(monkeypatch):
    def _no_engine():
        raise AssertionError("engine must not be created for an unsupported version")

    monkeypatch.setattr(client, "SnmpEngine", _no_engine)

    result = await health_check(_settings(version="3"))

    assert result.status is HealthStatus.UNSUPPORTED_VERSION
    assert "3" in result.detail


@pytest.mark.parametrize("value", [NoSuchInstance(""), NoSuchObject("")])
async def test_health_check_unsupported_oid_from_v2c_varbind(monkeypatch, make_varbind, value):
    _patch_raw(monkeypatch, _raw(var_binds=[make_varbind(value)]))

    result = await health_check(_settings())

    assert result.status is HealthStatus.UNSUPPORTED_OID
    assert "not available" in result.detail


async def test_health_check_unsupported_oid_from_v1_no_such_name_status(monkeypatch):
    _patch_raw(monkeypatch, _raw(error_status=2, error_index=1))

    result = await health_check(_settings(version="1"))

    assert result.status is HealthStatus.UNSUPPORTED_OID
    assert "noSuchName(2)" in result.detail


async def test_health_check_authorization_error_status_is_reported_as_auth_failure(monkeypatch):
    _patch_raw(monkeypatch, _raw(error_status=16, error_index=1))

    result = await health_check(_settings())

    assert result.status is HealthStatus.AUTHENTICATION_FAILED
    assert "authorizationError(16)" in result.detail


@pytest.mark.parametrize(
    "raw",
    [
        _raw(error_indication=errind.EmptyResponse()),
        _raw(error_indication=errind.OtherError()),
        _raw(error_status=5, error_index=1),
        _raw(),  # neither error nor varbinds
    ],
)
async def test_health_check_other_protocol_errors(monkeypatch, raw):
    _patch_raw(monkeypatch, raw)

    result = await health_check(_settings())

    assert result.status is HealthStatus.PROTOCOL_ERROR
    assert result.sys_descr is None
    assert result.detail


async def test_health_check_network_error(monkeypatch):
    async def failing_raw_get(settings, oid):
        raise SnmpNetworkError("SNMP transport failure: bad address")

    monkeypatch.setattr(client, "_raw_get", failing_raw_get)

    result = await health_check(_settings())

    assert result.status is HealthStatus.NETWORK_ERROR
    assert "bad address" in result.detail


async def test_health_check_result_never_contains_community(monkeypatch):
    _patch_raw(monkeypatch, _raw(error_indication=errind.RequestTimedOut()))

    result = await health_check(_settings(community="never-leak-this"))

    assert "never-leak-this" not in result.model_dump_json()
    assert "never-leak-this" not in repr(result)


# --- snmp_get: typed exceptions -------------------------------------------


@pytest.mark.parametrize(
    ("indication_name", "error_type"),
    [
        ("RequestTimedOut", SnmpTimeoutError),
        ("UnknownCommunityName", SnmpAuthenticationError),
        ("AuthenticationFailure", SnmpAuthenticationError),
        ("UnsupportedMsgProcessingModel", SnmpUnsupportedVersionError),
        ("UnsupportedSecurityModel", SnmpUnsupportedVersionError),
        ("EmptyResponse", SnmpProtocolError),
        ("OtherError", SnmpProtocolError),
        ("TooBig", SnmpProtocolError),
    ],
)
async def test_snmp_get_raises_typed_error_for_indication(monkeypatch, indication_name, error_type):
    _patch_raw(monkeypatch, _raw(error_indication=getattr(errind, indication_name)()))

    with pytest.raises(error_type):
        await client.snmp_get(_settings(), SYS_DESCR_OID)


async def test_snmp_get_returns_text_value(monkeypatch, make_varbind):
    _patch_raw(monkeypatch, _raw(var_binds=[make_varbind(OctetString("Home Router"))]))

    assert await client.snmp_get(_settings(), SYS_DESCR_OID) == "Home Router"


async def test_error_status_names_in_detail(monkeypatch):
    _patch_raw(monkeypatch, _raw(error_status=5, error_index=1))

    with pytest.raises(SnmpProtocolError, match=r"genErr\(5\) at index 1"):
        await client.snmp_get(_settings(), SYS_DESCR_OID)


# --- _raw_get: pysnmp wiring, version selection, engine cleanup ------------


@pytest.mark.parametrize(("version", "expected_mp_model"), [("1", 0), ("2c", 1)])
async def test_snmp_get_wires_settings_into_pysnmp(
    monkeypatch, make_varbind, version, expected_mp_model
):
    captured = {}
    engine = _FakeEngine()
    monkeypatch.setattr(client, "SnmpEngine", lambda: engine)

    async def fake_create(cls, address, **kwargs):
        captured["address"] = address
        captured["target_kwargs"] = kwargs
        return object()

    monkeypatch.setattr(client.UdpTransportTarget, "create", classmethod(fake_create))

    async def fake_get_cmd(snmp_engine, auth, target, context, *varbinds):
        captured["engine"] = snmp_engine
        captured["auth"] = auth
        captured["requested_varbinds"] = varbinds
        return None, 0, 0, (make_varbind(OctetString("Home Router")),)

    monkeypatch.setattr(client, "get_cmd", fake_get_cmd)

    result = await client.snmp_get(
        _settings(host="10.0.0.1", port=1161, version=version, timeout=0.5, retries=4),
        SYS_DESCR_OID,
    )

    assert result == "Home Router"
    assert captured["address"] == ("10.0.0.1", 1161)
    assert captured["target_kwargs"] == {"timeout": 0.5, "retries": 4}
    assert captured["engine"] is engine
    assert captured["auth"].communityName == "s3cret-community"
    assert captured["auth"].message_processing_model == expected_mp_model
    assert len(captured["requested_varbinds"]) == 1
    assert engine.closed is True


async def test_raw_get_closes_engine_and_wraps_transport_failure(monkeypatch):
    engine = _FakeEngine()
    monkeypatch.setattr(client, "SnmpEngine", lambda: engine)

    async def fake_create(cls, address, **kwargs):
        return object()

    monkeypatch.setattr(client.UdpTransportTarget, "create", classmethod(fake_create))

    async def boom(*args, **kwargs):
        raise PySnmpError("Bad IPv4/UDP transport address router.invalid@161")

    monkeypatch.setattr(client, "get_cmd", boom)

    with pytest.raises(SnmpNetworkError, match="Bad IPv4/UDP transport address"):
        await client._raw_get(_settings(), SYS_DESCR_OID)

    assert engine.closed is True


async def test_raw_get_rejects_unsupported_version_before_creating_engine(monkeypatch):
    def _no_engine():
        raise AssertionError("engine must not be created for an unsupported version")

    monkeypatch.setattr(client, "SnmpEngine", _no_engine)

    with pytest.raises(SnmpUnsupportedVersionError, match="'3' is not supported"):
        await client._raw_get(_settings(version="3"), SYS_DESCR_OID)

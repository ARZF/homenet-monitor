"""Tests for SnmpSession: walk layer, protocol choice, truncation, engine reuse and cleanup."""

from __future__ import annotations

import pytest
from pysnmp.error import PySnmpError
from pysnmp.hlapi.v3arch.asyncio import Integer, OctetString
from pysnmp.proto import errind
from pysnmp.proto.rfc1905 import EndOfMibView

from app.adapters.snmp import client
from app.adapters.snmp.client import SnmpSession, WalkResult
from app.adapters.snmp.errors import (
    SnmpNetworkError,
    SnmpProtocolError,
    SnmpTimeoutError,
    SnmpUnsupportedVersionError,
)
from app.core.config import SnmpSettings

IFDESCR = "1.3.6.1.2.1.2.2.1.2"
IFTYPE = "1.3.6.1.2.1.2.2.1.3"


def _settings(**overrides) -> SnmpSettings:
    values = {
        "host": "192.0.2.10",
        "port": 161,
        "version": "2c",
        "community": "s3cret-community",
        "timeout": 0.5,
        "retries": 1,
    }
    values.update(overrides)
    return SnmpSettings(_env_file=None, **values)


class _FakeEngine:
    def __init__(self):
        self.close_calls = 0

    def close_dispatcher(self):
        self.close_calls += 1


def _install_engine(monkeypatch) -> list[_FakeEngine]:
    engines: list[_FakeEngine] = []

    def factory():
        engines.append(_FakeEngine())
        return engines[-1]

    monkeypatch.setattr(client, "SnmpEngine", factory)
    return engines


def _install_target(monkeypatch) -> list[dict]:
    calls: list[dict] = []

    async def fake_create(cls, address, **kwargs):
        target = object()
        calls.append({"address": address, "kwargs": kwargs, "target": target})
        return target

    monkeypatch.setattr(client.UdpTransportTarget, "create", classmethod(fake_create))
    return calls


class _FakeWalk:
    """Async-generator stand-in for walk_cmd / bulk_walk_cmd that records its usage."""

    def __init__(self, batches):
        self.batches = batches
        self.calls: list[dict] = []
        self.yielded = 0
        self.closed = False

    def __call__(self, *args, **kwargs):
        self.calls.append({"args": args, "kwargs": kwargs})
        return self._stream()

    async def _stream(self):
        try:
            for batch in self.batches:
                if isinstance(batch, BaseException):
                    raise batch
                self.yielded += 1
                yield batch
        finally:
            self.closed = True


def _batch(resolve_varbind, *pairs):
    """A successful walk response batch from (oid, value) pairs."""
    return (None, 0, 0, tuple(resolve_varbind(oid, value) for oid, value in pairs))


def _ifdescr_rows(resolve_varbind, indexes):
    return _batch(resolve_varbind, *((f"{IFDESCR}.{i}", OctetString(f"if{i}")) for i in indexes))


def _assert_bulk_call_missing(*args, **kwargs):
    raise AssertionError("bulk_walk_cmd must not be used for SNMPv1")


# --- GETBULK vs GETNEXT ----------------------------------------------------


async def test_walk_v2c_uses_getbulk_with_engine_auth_and_target(monkeypatch, resolve_varbind):
    engines = _install_engine(monkeypatch)
    targets = _install_target(monkeypatch)
    bulk = _FakeWalk(
        [
            _batch(
                resolve_varbind,
                (f"{IFDESCR}.1", OctetString("eth0")),
                (f"{IFDESCR}.2", OctetString("wlan0")),
            )
        ]
    )
    getnext = _FakeWalk([])
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)
    monkeypatch.setattr(client, "walk_cmd", getnext)

    async with SnmpSession(_settings(version="2c", timeout=0.4, retries=2)) as session:
        walk = await session.walk(IFDESCR)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1", f"{IFDESCR}.2"]
    assert [str(row.value) for row in walk.rows] == ["eth0", "wlan0"]
    assert walk.truncated is False
    assert getnext.calls == []
    assert len(bulk.calls) == 1

    engine, auth, target, _context, non_repeaters, max_repetitions, _request = bulk.calls[0]["args"]
    assert engine is engines[0]
    assert target is targets[0]["target"]
    assert targets[0]["address"] == ("192.0.2.10", 161)
    assert targets[0]["kwargs"] == {"timeout": 0.4, "retries": 2}
    assert non_repeaters == 0
    assert max_repetitions == 10
    assert auth.message_processing_model == 1
    assert bulk.calls[0]["kwargs"] == {"lexicographicMode": False}


async def test_walk_v1_uses_getnext_not_getbulk(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    getnext = _FakeWalk([_batch(resolve_varbind, (f"{IFDESCR}.1", OctetString("eth0")))])
    monkeypatch.setattr(client, "walk_cmd", getnext)
    monkeypatch.setattr(client, "bulk_walk_cmd", _assert_bulk_call_missing)

    async with SnmpSession(_settings(version="1")) as session:
        walk = await session.walk(IFDESCR)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1"]
    assert walk.truncated is False
    assert len(getnext.calls) == 1
    args = getnext.calls[0]["args"]
    auth = args[1]
    assert auth.message_processing_model == 0
    assert getnext.calls[0]["kwargs"] == {"lexicographicMode": False}


# --- walk result handling --------------------------------------------------


async def test_walk_collects_rows_across_multiple_batches(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk(
        [
            _batch(resolve_varbind, (f"{IFDESCR}.1", OctetString("eth0"))),
            _batch(resolve_varbind, (f"{IFDESCR}.2", OctetString("wlan0"))),
        ]
    )
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1", f"{IFDESCR}.2"]
    assert walk.truncated is False
    assert bulk.yielded == 2
    assert bulk.closed is True


async def test_walk_returns_empty_result_for_empty_walk(monkeypatch):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    monkeypatch.setattr(client, "bulk_walk_cmd", _FakeWalk([]))

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR)

    assert walk == WalkResult(rows=(), truncated=False)


async def test_walk_stops_at_rows_outside_requested_subtree(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk(
        [
            _batch(resolve_varbind, (f"{IFDESCR}.1", OctetString("eth0"))),
            # The agent jumped into the next column: outside the requested subtree.
            _batch(
                resolve_varbind,
                (f"{IFTYPE}.1", Integer(6)),
                (f"{IFDESCR}.2", OctetString("wlan0")),
            ),
            _batch(resolve_varbind, (f"{IFDESCR}.3", OctetString("never-reached"))),
        ]
    )
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1"]
    assert walk.truncated is False
    assert bulk.yielded == 2  # the stream was abandoned at the boundary
    assert bulk.closed is True  # and closed deterministically


async def test_walk_stops_at_end_of_mib_marker(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk(
        [
            _batch(
                resolve_varbind,
                (f"{IFDESCR}.1", OctetString("eth0")),
                (f"{IFDESCR}.2", EndOfMibView("")),
            )
        ]
    )
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1"]
    assert walk.truncated is False


async def test_walk_v1_no_such_name_ends_walk_without_error(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    getnext = _FakeWalk(
        [
            _batch(resolve_varbind, (f"{IFDESCR}.1", OctetString("eth0"))),
            (None, 2, 1, ()),  # SNMPv1 noSuchName: pysnmp normally hides this
        ]
    )
    monkeypatch.setattr(client, "walk_cmd", getnext)

    async with SnmpSession(_settings(version="1")) as session:
        walk = await session.walk(IFDESCR)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1"]
    assert walk.truncated is False


# --- truncation reporting --------------------------------------------------


async def test_walk_not_truncated_when_table_has_exactly_max_rows(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk([_ifdescr_rows(resolve_varbind, [1, 2, 3])])
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR, max_rows=3)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.{i}" for i in (1, 2, 3)]
    assert walk.truncated is False  # the table ended on its own, nothing was cut off
    assert bulk.yielded == 1


async def test_walk_not_truncated_when_end_of_mib_follows_the_cap(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk(
        [
            _batch(
                resolve_varbind,
                (f"{IFDESCR}.1", OctetString("if1")),
                (f"{IFDESCR}.2", OctetString("if2")),
                (f"{IFDESCR}.3", EndOfMibView("")),
            )
        ]
    )
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR, max_rows=2)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1", f"{IFDESCR}.2"]
    assert walk.truncated is False


async def test_walk_reports_truncation_when_more_rows_exist(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk(
        [
            _ifdescr_rows(resolve_varbind, [1, 2]),
            _ifdescr_rows(resolve_varbind, [3]),
            _ifdescr_rows(resolve_varbind, [4]),  # exists, but must not be collected
        ]
    )
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR, max_rows=3)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.{i}" for i in (1, 2, 3)]
    assert walk.truncated is True
    assert len(walk.rows) == 3
    assert bulk.yielded == 3  # the 4th row was seen, so truncation is real, not a guess
    assert bulk.closed is True  # and the walk was cut off deterministically


async def test_walk_reports_truncation_within_a_single_bulk_batch(monkeypatch, resolve_varbind):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk([_ifdescr_rows(resolve_varbind, [1, 2, 3, 4, 5])])
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        walk = await session.walk(IFDESCR, max_rows=2)

    assert [row.oid for row in walk.rows] == [f"{IFDESCR}.1", f"{IFDESCR}.2"]
    assert walk.truncated is True
    assert bulk.closed is True


async def test_truncated_walk_keeps_reporting_timeouts_as_errors(monkeypatch):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    monkeypatch.setattr(client, "bulk_walk_cmd", _FakeWalk([(errind.RequestTimedOut(), 0, 0, ())]))

    async with SnmpSession(_settings()) as session:
        with pytest.raises(SnmpTimeoutError, match="cannot distinguish"):
            await session.walk(IFDESCR, max_rows=1)


# --- walk failures ---------------------------------------------------------


async def test_walk_timeout_raises_typed_error_and_cleans_up(monkeypatch):
    engines = _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk([(errind.RequestTimedOut(), 0, 0, ())])
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    with pytest.raises(SnmpTimeoutError, match="cannot distinguish"):
        async with SnmpSession(_settings()) as session:
            await session.walk(IFDESCR)

    assert bulk.closed is True
    assert engines[0].close_calls == 1


async def test_walk_transport_exception_is_wrapped_as_network_error(monkeypatch):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    bulk = _FakeWalk([PySnmpError("Bad IPv4/UDP transport address router.invalid@161")])
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        with pytest.raises(SnmpNetworkError, match="SNMP transport failure"):
            await session.walk(IFDESCR)

    assert bulk.closed is True


async def test_walk_error_status_raises_protocol_error(monkeypatch):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    monkeypatch.setattr(client, "bulk_walk_cmd", _FakeWalk([(None, 5, 1, ())]))

    async with SnmpSession(_settings()) as session:
        with pytest.raises(SnmpProtocolError, match=r"genErr\(5\) at index 1"):
            await session.walk(IFDESCR)


async def test_walk_non_increasing_oid_becomes_protocol_error(monkeypatch):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    monkeypatch.setattr(client, "bulk_walk_cmd", _FakeWalk([(errind.oidNotIncreasing, 0, 0, ())]))

    async with SnmpSession(_settings()) as session:
        with pytest.raises(SnmpProtocolError, match="OidNotIncreasing"):
            await session.walk(IFDESCR)


async def test_walk_rejects_non_numeric_oid_before_touching_transport(monkeypatch):
    _install_engine(monkeypatch)
    targets = _install_target(monkeypatch)
    bulk = _FakeWalk([])
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    async with SnmpSession(_settings()) as session:
        with pytest.raises(SnmpProtocolError, match="numeric OID"):
            await session.walk("IF-MIB::ifDescr")

    assert targets == []
    assert bulk.calls == []


async def test_walk_errors_never_contain_community(monkeypatch):
    _install_engine(monkeypatch)
    _install_target(monkeypatch)
    monkeypatch.setattr(client, "bulk_walk_cmd", _FakeWalk([(errind.RequestTimedOut(), 0, 0, ())]))

    async with SnmpSession(_settings(community="never-leak-this")) as session:
        with pytest.raises(SnmpTimeoutError) as exc_info:
            await session.walk(IFDESCR)
        assert "never-leak-this" not in repr(session)

    assert "never-leak-this" not in str(exc_info.value)
    assert "never-leak-this" not in repr(exc_info.value)


# --- engine reuse, cleanup, lifecycle --------------------------------------


async def test_session_reuses_engine_and_target_across_operations(monkeypatch, resolve_varbind):
    engines = _install_engine(monkeypatch)
    targets = _install_target(monkeypatch)
    get_seen: list[tuple] = []

    async def fake_get_cmd(engine, auth, target, context, *varbinds):
        get_seen.append((engine, target))
        return None, 0, 0, (resolve_varbind("1.3.6.1.2.1.1.1.0", OctetString("Home Router")),)

    monkeypatch.setattr(client, "get_cmd", fake_get_cmd)
    bulk = _FakeWalk([_batch(resolve_varbind, (f"{IFDESCR}.1", OctetString("eth0")))])
    monkeypatch.setattr(client, "bulk_walk_cmd", bulk)

    session = SnmpSession(_settings())
    try:
        assert str(await session.get("1.3.6.1.2.1.1.1.0")) == "Home Router"
        assert str(await session.get("1.3.6.1.2.1.1.1.0")) == "Home Router"
        await session.walk(IFDESCR)
        await session.walk(IFDESCR)

        engine = engines[0]
        target = targets[0]["target"]
        assert len(engines) == 1
        assert len(targets) == 1
        assert get_seen == [(engine, target), (engine, target)]
        assert [call["args"][0] for call in bulk.calls] == [engine, engine]
        assert engine.close_calls == 0
    finally:
        session.close()

    assert engine.close_calls == 1
    session.close()  # idempotent
    assert engine.close_calls == 1


async def test_context_manager_closes_engine_when_operation_fails(monkeypatch):
    engines = _install_engine(monkeypatch)
    _install_target(monkeypatch)

    async def failing_get_cmd(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(client, "get_cmd", failing_get_cmd)

    with pytest.raises(RuntimeError, match="boom"):
        async with SnmpSession(_settings()) as session:
            await session.get("1.3.6.1.2.1.1.1.0")

    assert engines[0].close_calls == 1


async def test_closed_session_refuses_operations(monkeypatch):
    engines = _install_engine(monkeypatch)
    _install_target(monkeypatch)

    async def forbidden_get_cmd(*args, **kwargs):
        raise AssertionError("no request may be sent on a closed session")

    monkeypatch.setattr(client, "get_cmd", forbidden_get_cmd)

    session = SnmpSession(_settings())
    session.close()

    with pytest.raises(SnmpProtocolError, match="closed"):
        await session.get("1.3.6.1.2.1.1.1.0")
    assert engines[0].close_calls == 1


def test_unsupported_version_raises_before_creating_engine(monkeypatch):
    def _no_engine():
        raise AssertionError("engine must not be created for an unsupported version")

    monkeypatch.setattr(client, "SnmpEngine", _no_engine)

    with pytest.raises(SnmpUnsupportedVersionError, match="'3' is not supported"):
        SnmpSession(_settings(version="3"))

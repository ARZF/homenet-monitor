"""Shared helpers that fake pysnmp exchanges in tests (no router or network involved)."""

from __future__ import annotations

from pysnmp.hlapi.v3arch.asyncio.cmdgen import VB_PROCESSOR

from app.adapters.snmp import client
from app.core.config import SnmpSettings


def settings(**overrides) -> SnmpSettings:
    values = {
        "host": "192.0.2.10",
        "port": 161,
        "version": "2c",
        "community": "s3cret-community",
        "timeout": 0.5,
        "retries": 0,
    }
    values.update(overrides)
    return SnmpSettings(_env_file=None, **values)


def request_oid(engine, varbind) -> str:
    """Resolve a request varbind the way pysnmp does, to see which OID was asked for."""
    resolved = VB_PROCESSOR.make_varbinds(engine.cache, (varbind,))
    return str(resolved[0][0])


def batch(resolve_varbind, *pairs):
    """A successful response batch built from (oid, value) pairs."""
    return (None, 0, 0, tuple(resolve_varbind(oid, value) for oid, value in pairs))


def error_batch(indication, *, status: int = 0, index: int = 0):
    """A response batch carrying an error indication and/or error-status."""
    return (indication, status, index, ())


def install_get(
    monkeypatch, resolve_varbind, responses: dict, *, targets_seen: list | None = None
) -> list[str]:
    """Mock pysnmp get_cmd. ``responses`` maps OID -> raw value, raw tuple, or exception.

    ``targets_seen`` optionally collects the ``(host, port)`` transport address of each request.
    """
    calls: list[str] = []

    async def fake_get_cmd(engine, auth, target, context, *varbinds):
        oid = request_oid(engine, varbinds[0])
        calls.append(oid)
        if targets_seen is not None:
            targets_seen.append(target.transport_address)
        response = responses[oid]
        if isinstance(response, BaseException):
            raise response
        if isinstance(response, tuple):
            return response
        return None, 0, 0, (resolve_varbind(oid, response),)

    monkeypatch.setattr(client, "get_cmd", fake_get_cmd)
    return calls


def install_walk(
    monkeypatch, columns: dict, *, version: str = "2c", targets_seen: list | None = None
) -> list[str]:
    """Mock the walk primitive for ``version``; the other primitive must never be used.

    ``columns`` maps column OID -> list of raw walk response tuples (absent = empty walk).
    ``targets_seen`` optionally collects the ``(host, port)`` transport address of each request.
    """
    attr = "walk_cmd" if version == "1" else "bulk_walk_cmd"
    forbidden_attr = "bulk_walk_cmd" if version == "1" else "walk_cmd"
    calls: list[str] = []

    async def fake_walk(*args, **kwargs):
        oid = request_oid(args[0], args[-1])
        calls.append(oid)
        if targets_seen is not None:
            targets_seen.append(args[2].transport_address)
        spec = columns.get(oid, [])
        if isinstance(spec, BaseException):
            raise spec
        for raw in spec:
            yield raw

    def forbidden(*args, **kwargs):
        raise AssertionError(f"{forbidden_attr} must not be used for SNMPv{version}")

    monkeypatch.setattr(client, attr, fake_walk)
    monkeypatch.setattr(client, forbidden_attr, forbidden)
    return calls
